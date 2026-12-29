using System.Diagnostics;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class DecisionAdmissionTests
{
    private const string Owner = "S-1-5-21-1000";
    private const string OtherOwner = "S-1-5-21-2000";
    private static readonly long s_minute = 60 * Stopwatch.Frequency;

    [Theory]
    [InlineData(false, false, 2)]
    [InlineData(false, true, 8)]
    [InlineData(true, false, 1)]
    [InlineData(true, true, 2)]
    public void ContendingSandboxesCannotExceedConcurrency(bool final, bool distinctOwners, int limit)
    {
        var admission = new DecisionAdmission(static () => 0);
        var contenders = new DecisionAdmission.Lease?[128];
        var options = new ParallelOptions { CancellationToken = TestContext.Current.CancellationToken };
        Parallel.For(0, contenders.Length, options, i =>
        {
            string owner = distinctOwners ? $"S-1-5-21-{i}" : (i % 2 == 0 ? Owner : " s-1-5-21-1000 ");
            contenders[i] = admission.TryReserve(owner, 1, final);
        });

        try
        {
            Assert.Equal(limit, contenders.Count(static lease => lease is not null));
            using DecisionAdmission.Lease independent = Reserve(admission, Owner, 1, !final);
        }
        finally
        {
            foreach (DecisionAdmission.Lease? lease in contenders)
            {
                lease?.Dispose();
            }
        }

        using DecisionAdmission.Lease replacement = Reserve(admission, Owner, 1, final);
    }

    [Fact]
    public void PreDispatchCancellationReturnsBothCallsButFailedAttemptsStayCharged()
    {
        long now = 0;
        var admission = new DecisionAdmission(() => now);
        DecisionAdmission.Lease abandoned = Reserve(admission, Owner, 2);
        abandoned.CancelBeforeDispatch();
        abandoned.Dispose();

        for (int i = 0; i < 11; i++)
        {
            DecisionAdmission.Lease attempt = Reserve(admission, Owner, 2);
            attempt.Dispose();
            attempt.CancelBeforeDispatch();
        }

        now = s_minute / 2;
        Reserve(admission, Owner).Dispose();
        Assert.Null(admission.TryReserve(Owner, 2, false));
        Reserve(admission, Owner).Dispose();
        Assert.Null(admission.TryReserve(Owner, 1, false));
        using DecisionAdmission.Lease other = Reserve(admission, OtherOwner);
        using DecisionAdmission.Lease final = Reserve(admission, Owner, 1, true);

        now = s_minute - 1;
        Assert.Null(admission.TryReserve(Owner, 1, false));
        now++;
        // Only the first 22 calls have expired. There is no fixed-minute reset.
        for (int i = 0; i < 11; i++)
        {
            Reserve(admission, Owner, 2).Dispose();
        }

        Assert.Null(admission.TryReserve(Owner, 1, false));
    }

    [Fact]
    public void OutstandingWorkSurvivesWindowExpiryAndTimeoutChargesStartAtCompletion()
    {
        long now = 0;
        var admission = new DecisionAdmission(() => now);
        DecisionAdmission.Lease stalled = Reserve(admission, Owner, 2);
        DecisionAdmission.Lease canceled = Reserve(admission, Owner, 2);
        now = 10 * s_minute;
        Assert.Null(admission.TryReserve(Owner, 1, false));
        canceled.CancelBeforeDispatch();
        for (int i = 0; i < 11; i++)
        {
            Reserve(admission, Owner, 2).Dispose();
        }

        Assert.Null(admission.TryReserve(Owner, 1, false));
        now = 0;
        stalled.Dispose();
        now = 11 * s_minute - 1;
        Assert.Null(admission.TryReserve(Owner, 1, false));
        now++;
        using DecisionAdmission.Lease retry = Reserve(admission, Owner, 2);
    }

    [Theory]
    [InlineData(false, 96)]
    [InlineData(true, 16)]
    public void OwnerChurnCannotBypassGlobalRateOrBlockRecovery(bool final, int limit)
    {
        long now = 0;
        var admission = new DecisionAdmission(() => now);
        for (int i = 0; i < limit; i++)
        {
            Reserve(admission, $"S-1-5-21-{i}", 1, final).Dispose();
        }

        for (int i = limit; i < 4096; i++)
        {
            Assert.Null(admission.TryReserve($"S-1-5-21-{i}", 1, final));
        }

        using DecisionAdmission.Lease independent = Reserve(admission, Owner, 1, !final);
        now = s_minute;
        using DecisionAdmission.Lease recovered = Reserve(admission, Owner, 1, final);
    }

    [Fact]
    public void FinalAllowanceIsBoundedPerOwnerAndCannotFundMetadata()
    {
        var admission = new DecisionAdmission(static () => 0);
        Assert.Null(admission.TryReserve(null, 1, false));
        Assert.Null(admission.TryReserve(" ", 1, true));
        Assert.Null(admission.TryReserve(new string('1', 1024), 1, false));
        Assert.Null(admission.TryReserve(Owner, 0, false));
        Assert.Null(admission.TryReserve(Owner, 3, false));
        Assert.Null(admission.TryReserve(Owner, 2, true));

        for (int i = 0; i < 4; i++)
        {
            Reserve(admission, Owner, 1, true).Dispose();
        }

        Assert.Null(admission.TryReserve(Owner, 1, true));
        using DecisionAdmission.Lease other = Reserve(admission, OtherOwner, 1, true);
    }

    private static DecisionAdmission.Lease Reserve(
        DecisionAdmission admission, string owner, int calls = 1, bool final = false) =>
        Assert.IsType<DecisionAdmission.Lease>(admission.TryReserve(owner, calls, final));
}
