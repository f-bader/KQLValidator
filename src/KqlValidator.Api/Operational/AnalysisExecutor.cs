using System.Collections.Concurrent;
using KqlValidator.Contracts;
using KqlValidator.Validation;

namespace KqlValidator.Operational;

public sealed class AnalysisExecutor : IDisposable
{
    private readonly Func<ValidateRequest, CancellationToken, ValidationResponse> validate;
    private readonly Func<TransformationValidationRequest, CancellationToken, TransformationValidationResponse> validateTransformation;
    private readonly AnalysisHealthState health;
    private readonly AnalysisMetrics metrics;
    private readonly TimeProvider timeProvider;
    private readonly TimeSpan analysisDeadline;
    private readonly SemaphoreSlim concurrency = new(2, 2);
    private int queued;

    public AnalysisExecutor(
        KqlValidationService validator,
        AzureMonitorTransformationValidationService transformationValidator,
        AnalysisHealthState health,
        AnalysisMetrics metrics,
        TimeProvider timeProvider)
        : this(validator.Validate, transformationValidator.Validate, health, metrics, timeProvider, TimeSpan.FromSeconds(5))
    {
    }

    // Seam for tests: a stub analysis and a short deadline exercise the timeout paths quickly.
    public AnalysisExecutor(
        Func<ValidateRequest, CancellationToken, ValidationResponse> validate,
        AnalysisHealthState health,
        AnalysisMetrics metrics,
        TimeProvider timeProvider,
        TimeSpan analysisDeadline)
        : this(validate, (_, _) => throw new NotSupportedException(), health, metrics, timeProvider, analysisDeadline)
    {
    }

    public AnalysisExecutor(
        Func<ValidateRequest, CancellationToken, ValidationResponse> validate,
        Func<TransformationValidationRequest, CancellationToken, TransformationValidationResponse> validateTransformation,
        AnalysisHealthState health,
        AnalysisMetrics metrics,
        TimeProvider timeProvider,
        TimeSpan analysisDeadline)
    {
        this.validate = validate;
        this.validateTransformation = validateTransformation;
        this.health = health;
        this.metrics = metrics;
        this.timeProvider = timeProvider;
        this.analysisDeadline = analysisDeadline;
    }

    public void Dispose() => concurrency.Dispose();

    public async Task<ValidationResponse> ExecuteAsync(ValidateRequest request, CancellationToken cancellationToken)
        => await ExecuteCoreAsync(token => validate(request, token), cancellationToken);

    public async Task<TransformationValidationResponse> ExecuteTransformationAsync(
        TransformationValidationRequest request,
        CancellationToken cancellationToken)
        => await ExecuteCoreAsync(token => validateTransformation(request, token), cancellationToken);

    private async Task<TResponse> ExecuteCoreAsync<TResponse>(
        Func<CancellationToken, TResponse> analyze,
        CancellationToken cancellationToken)
    {
        var started = timeProvider.GetTimestamp();
        metrics.Request();
        var timeout = new CancellationTokenSource(analysisDeadline, timeProvider);
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        Task<TResponse>? work = null;

        try
        {
            if (Interlocked.Increment(ref queued) > 8)
            {
                Interlocked.Decrement(ref queued);
                metrics.QueueRejected();
                throw new AnalysisQueueFullException();
            }

            try
            {
                await concurrency.WaitAsync(deadline.Token);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                metrics.DeadlineExceeded();
                throw new AnalysisDeadlineExceededException();
            }
            finally
            {
                Interlocked.Decrement(ref queued);
            }

            Guid operation = default;
            var healthStarted = false;
            try
            {
                operation = health.Start();
                healthStarted = true;
                work = Task.Run(() =>
                {
                    try { return analyze(deadline.Token); }
                    finally
                    {
                        health.Complete(operation);
                        concurrency.Release();
                    }
                }, CancellationToken.None);
            }
            catch
            {
                if (healthStarted)
                    health.Complete(operation);
                concurrency.Release();
                throw;
            }

            try
            {
                return await work.WaitAsync(deadline.Token);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                metrics.DeadlineExceeded();
                throw new AnalysisDeadlineExceededException();
            }
        }
        finally
        {
            metrics.Duration(timeProvider.GetElapsedTime(started));
            // Both token sources are disposed only after both sides finish observing the token.
            // Observing completed.Exception prevents an abandoned worker's cancellation from
            // surfacing as an unobserved task exception.
            if (work is null)
            {
                deadline.Dispose();
                timeout.Dispose();
            }
            else
            {
                _ = work.ContinueWith(
                    completed =>
                    {
                        _ = completed.Exception;
                        deadline.Dispose();
                        timeout.Dispose();
                    },
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
    }
}

public sealed class AnalysisHealthState(TimeProvider timeProvider)
{
    private readonly ConcurrentDictionary<Guid, long> active = new();

    public Guid Start()
    {
        var id = Guid.NewGuid();
        active[id] = timeProvider.GetTimestamp();
        return id;
    }

    public void Complete(Guid operation) => active.TryRemove(operation, out _);

    public bool IsReady => IsBelow(TimeSpan.FromSeconds(10));

    public bool IsLive => IsBelow(TimeSpan.FromSeconds(30));

    private bool IsBelow(TimeSpan threshold)
    {
        foreach (var (_, started) in active)
        {
            if (timeProvider.GetElapsedTime(started) >= threshold)
                return false;
        }
        return true;
    }
}

public sealed class AnalysisQueueFullException : Exception
{
    public AnalysisQueueFullException() : base("The anonymous validation queue is full.") { }
}

public sealed class AnalysisDeadlineExceededException : Exception
{
    public AnalysisDeadlineExceededException() : base("Static analysis did not finish within five seconds.") { }
}
