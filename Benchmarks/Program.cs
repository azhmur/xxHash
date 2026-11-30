using BenchmarkDotNet.Columns;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;

// Pick benchmarks on the command line, e.g. --filter '*' (all) or --filter '*StreamingTests*'.
var config = DefaultConfig.Instance
    .AddJob(Job.MediumRun.WithLaunchCount(1).WithAffinity(0x1))
    .WithSummaryStyle(BenchmarkDotNet.Reports.SummaryStyle.Default.WithRatioStyle(RatioStyle.Value));

BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args, config);
