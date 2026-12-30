using KqlValidator.Contracts;
using KqlValidator.Operational;

namespace KqlValidator.Tests;

public sealed class OperationalTests
{
    private static readonly ValidateRequest AnyRequest = new("DeviceEvents | take 1", KqlEnvironment.Xdr, LintProfile.General);
    private static readonly TransformationValidationRequest AnyTransformation = new(
        "source | extend TimeGenerated = now()", [new("Message", "string")]);

    private static ValidationResponse FastResponse() =>
        new(true, "test", "test", [], [], [], [], [], 0);

    private static TransformationValidationResponse FastTransformationResponse() =>
        new(true, "test", [], [], [], [], 0);

    private static AnalysisExecutor Executor(
        Func<ValidateRequest, CancellationToken, ValidationResponse> validate,
        TimeSpan? deadline = null) =>
        new(validate, new AnalysisHealthState(TimeProvider.System), new AnalysisMetrics(), TimeProvider.System,
            deadline ?? TimeSpan.FromMilliseconds(250));

    [Fact]
    public async Task Deadline_cancels_spinning_analysis_and_frees_the_permit()
    {
        var calls = 0;
        var executor = Executor((_, token) =>
        {
            if (Interlocked.Increment(ref calls) <= 2)
            {
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    Thread.Sleep(10);
                }
            }

            return FastResponse();
        });

        await Assert.ThrowsAsync<AnalysisDeadlineExceededException>(
            () => executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<AnalysisDeadlineExceededException>(
            () => executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken));

        // Both abandoned analyses observe their tokens and release their permits, so a
        // subsequent fast request finds a free slot. Retry to absorb scheduler delays
        // longer than the short test deadline on loaded machines.
        ValidationResponse? response = null;
        for (var attempt = 0; attempt < 20 && response is null; attempt++)
        {
            try
            {
                response = await executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken);
            }
            catch (AnalysisDeadlineExceededException)
            {
            }
        }

        Assert.NotNull(response);
        Assert.True(response.Valid);
    }

    [Fact]
    public async Task Queue_overflow_is_rejected_with_queue_full()
    {
        using var release = new ManualResetEventSlim();
        var executor = Executor((_, token) =>
        {
            release.Wait(token);
            return FastResponse();
        }, TimeSpan.FromSeconds(30));

        // Two analyses occupy the permits; eight more fill the queue.
        var inFlight = Enumerable.Range(0, 10)
            .Select(_ => executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken))
            .ToArray();

        await Assert.ThrowsAsync<AnalysisQueueFullException>(
            () => executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken));

        release.Set();
        await Task.WhenAll(inFlight);
        Assert.All(inFlight, task => Assert.True(task.Result.Valid));
    }

    [Fact]
    public async Task Ordinary_and_transformation_requests_share_the_same_queue()
    {
        using var release = new ManualResetEventSlim();
        var executor = new AnalysisExecutor(
            (_, token) => { release.Wait(token); return FastResponse(); },
            (_, token) => { release.Wait(token); return FastTransformationResponse(); },
            new AnalysisHealthState(TimeProvider.System), new AnalysisMetrics(), TimeProvider.System,
            TimeSpan.FromSeconds(30));

        var inFlight = new List<Task>
        {
            executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken),
            executor.ExecuteTransformationAsync(AnyTransformation, TestContext.Current.CancellationToken),
        };
        for (var index = 0; index < 8; index++)
            inFlight.Add(index % 2 == 0
                ? executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken)
                : executor.ExecuteTransformationAsync(AnyTransformation, TestContext.Current.CancellationToken));

        await Assert.ThrowsAsync<AnalysisQueueFullException>(() =>
            executor.ExecuteTransformationAsync(AnyTransformation, TestContext.Current.CancellationToken));

        release.Set();
        await Task.WhenAll(inFlight);
    }

    [Fact]
    public async Task Immediately_failing_analysis_surfaces_its_own_exception()
    {
        var executor = Executor(
            (_, _) => throw new Validation.RequestValidationException("query", "invalid"),
            TimeSpan.FromSeconds(5));

        // A worker that faults before WaitAsync registers on the deadline token used to
        // race the token-source disposal and surface ObjectDisposedException instead.
        for (var attempt = 0; attempt < 200; attempt++)
        {
            await Assert.ThrowsAsync<Validation.RequestValidationException>(
                () => executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken));
        }
    }

    [Fact]
    public async Task Client_cancellation_propagates_instead_of_reporting_a_deadline()
    {
        var executor = Executor((_, _) => FastResponse());
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => executor.ExecuteAsync(AnyRequest, cancelled.Token));
    }

    [Fact]
    public void Analysis_health_recovers_after_operation_completes()
    {
        var clock = new AdjustableTimeProvider();
        var state = new AnalysisHealthState(clock);
        var operation = state.Start();

        clock.Advance(TimeSpan.FromSeconds(11));
        Assert.False(state.IsReady);
        Assert.True(state.IsLive);
        clock.Advance(TimeSpan.FromSeconds(20));
        Assert.False(state.IsLive);

        state.Complete(operation);
        Assert.True(state.IsReady);
        Assert.True(state.IsLive);
    }

    [Fact]
    public async Task Non_deadline_operation_canceled_inside_analysis_propagates()
    {
        using var executor = Executor((_, _) => throw new OperationCanceledException("inner"), TimeSpan.FromSeconds(30));

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => executor.ExecuteAsync(AnyRequest, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Analysis_health_ignores_wall_clock_jumps()
    {
        var clock = new AdjustableTimeProvider();
        var state = new AnalysisHealthState(clock);
        var operation = state.Start();

        clock.JumpWallClock(TimeSpan.FromMinutes(5));
        Assert.True(state.IsReady);
        Assert.True(state.IsLive);

        state.Complete(operation);
    }

    private sealed class AdjustableTimeProvider : TimeProvider
    {
        private DateTimeOffset now = DateTimeOffset.UnixEpoch;
        private long timestamp;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => timestamp;

        public override DateTimeOffset GetUtcNow() => now;

        public void Advance(TimeSpan duration)
        {
            now += duration;
            timestamp += duration.Ticks;
        }

        public void JumpWallClock(TimeSpan duration) => now += duration;
    }
}
