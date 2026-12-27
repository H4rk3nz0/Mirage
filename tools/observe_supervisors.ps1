#Requires -Version 7.0
# Run only a trusted locally built mirage-client-gui Rust test executable.
# All workers share a clock that starts after the last warm-up.
param(
    [Parameter(Mandatory)][string]$TestBinary,
    [Parameter(Mandatory)][string]$Report,
    [switch]$HandleTypes,
    [switch]$VerifyJoins,
    [switch]$VerifyExits,
    [switch]$ClassifyThreads,
    [switch]$Controls,
    [switch]$ThreadOverlap
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'This observer requires Windows.' }
$roles = @('idle', 'restart')
if ($ThreadOverlap) { $Controls = $true }
if ($Controls) {
    $ClassifyThreads = $true
    $roles += 'threads', 'helpers'
}
if ($ClassifyThreads) { $VerifyExits = $true }
if ($VerifyExits) { $VerifyJoins = $true }
if ($VerifyJoins) { $HandleTypes = $true }
if ($HandleTypes) {
    Add-Type -Path (Join-Path $PSScriptRoot 'SupervisorHandleCounts.cs')
}
$binary = (Resolve-Path -LiteralPath $TestBinary).Path
$hash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
$workers = [ordered]@{}
$baselineThreads = @{}
$readers = @{}
$samples = [Collections.Generic.List[object]]::new()
$record = [ordered]@{
    schema_version = 1 + [int]$HandleTypes.IsPresent + [int]$VerifyJoins.IsPresent + [int]$VerifyExits.IsPresent + [int]$ClassifyThreads.IsPresent + [int]$Controls.IsPresent + [int]$ThreadOverlap.IsPresent
    test_sha256 = $hash
    windows_build = [Environment]::OSVersion.Version.Build
    warmup_cycles_each = 1
    samples = $samples
    outcomes = [ordered]@{}
    stage = 'start'
}
$stream = [IO.File]::Open($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report),
                         [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
$clock = [Diagnostics.Stopwatch]::StartNew()

function Wait-WorkerLine([string]$Role, [long]$Deadline) {
    $remaining = $Deadline - $clock.ElapsedMilliseconds
    if ($remaining -le 0 -or !$readers[$Role].Wait([int]$remaining)) {
        throw "Missed response deadline for $Role."
    }
    return $readers[$Role].Result
}

function Measure-ThreadOverlap([string]$Role, [Diagnostics.ProcessThreadCollection]$Threads) {
    # A thread ID can be reused. Keep both parts of each key in memory only.
    $current = [Collections.Generic.HashSet[string]]::new()
    foreach ($thread in $Threads) {
        $started = $thread.StartTime.ToUniversalTime().Ticks
        if (!$current.Add("$($thread.Id)/$started")) { throw "Duplicate $Role thread." }
    }
    if (!$baselineThreads.ContainsKey($Role)) { $baselineThreads[$Role] = $current }
    $first = $baselineThreads[$Role]
    $retained = 0
    foreach ($key in $first) {
        if ($current.Contains($key)) { $retained++ }
    }
    return [ordered]@{
        retained = $retained
        departed = $first.Count - $retained
        added = $current.Count - $retained
    }
}

function Save-Sample([int]$Second, [string]$Phase) {
    while (($remaining = $Second * 1000 - $clock.ElapsedMilliseconds) -gt 0) {
        Start-Sleep -Milliseconds $remaining
    }
    $sample = [ordered]@{ scheduled_s = $Second; phase = $Phase }
    foreach ($role in $workers.Keys) {
        $proc = $workers[$role]
        $proc.Refresh()
        if ($proc.HasExited) { throw "Unexpected $role worker exit." }
        $handles = $proc.HandleCount
        $sampledThreads = $proc.Threads
        $sample[$role] = [ordered]@{
            handles = $handles
            threads = $sampledThreads.Count
            elapsed_ms = $clock.ElapsedMilliseconds
        }
        if ($HandleTypes -and $Phase -in 'baseline', 'final') {
            if ($ClassifyThreads) {
                $counts = [SupervisorHandleCounts]::Measure($proc, $sampledThreads)
            } else {
                $counts = [SupervisorHandleCounts]::Measure($proc)
            }
            $sample[$role].by_type = [ordered]@{
                other = $counts[0]; process = $counts[1]; thread = $counts[2]
                mutex = $counts[3]; event = $counts[4]; section = $counts[5]; semaphore = $counts[6]
            }
            if ($ClassifyThreads) {
                $sample[$role].thread_handles = [ordered]@{
                    live = $counts[7]; exited = $counts[8]; other_process = $counts[9]; unknown = $counts[10]
                }
            }
            if ($ThreadOverlap) {
                $sample[$role].thread_overlap = Measure-ThreadOverlap $role $sampledThreads
            }
            if ($VerifyExits) { $sample[$role].captured_ms = $clock.ElapsedMilliseconds }
        }
    }
    $samples.Add($sample)
}

try {
    foreach ($role in $roles) {
        $info = [Diagnostics.ProcessStartInfo]::new($binary)
        $info.Arguments = 'lifecycle::observed_supervisor --ignored --exact --nocapture --test-threads=1'
        $info.CreateNoWindow = $true
        $info.UseShellExecute = $false
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
        $info.Environment['MIRAGE_PAIRED_TEST'] = '1'
        $info.Environment['MIRAGE_REPORT_JOINS'] = [string][int]$VerifyJoins.IsPresent
        $info.Environment['MIRAGE_REPORT_REAPS'] = [string][int]$VerifyExits.IsPresent
        $info.Environment.Remove('MIRAGE_TEST_CHILD') | Out-Null
        $proc = [Diagnostics.Process]::Start($info)
        $workers[$role] = $proc
        $readers[$role] = $proc.StandardError.ReadLineAsync()
    }
    $record.stage = 'warmup'
    foreach ($role in $workers.Keys) {
        if ((Wait-WorkerLine $role 30000) -cne 'primed') { throw "Missing $role warm-up." }
    }
    $clock.Restart()
    $record.stage = 'baseline'
    foreach ($second in 0, 1, 3, 6, 10, 20, 30, 45, 60) { Save-Sample $second 'settling' }
    foreach ($second in 70, 75, 80) { Save-Sample $second 'baseline' }
    $record.stage = 'work'
    foreach ($role in $workers.Keys) {
        $readers[$role] = $workers[$role].StandardError.ReadLineAsync()
        $record.outcomes[$role] = [ordered]@{ sent_ms = $clock.ElapsedMilliseconds }
        $workers[$role].StandardInput.WriteLine($role)
        $workers[$role].StandardInput.Flush()
    }
    foreach ($second in 90, 105, 120, 135, 150, 165, 180, 195, 210) { Save-Sample $second 'work' }
    foreach ($role in $workers.Keys) {
        $line = Wait-WorkerLine $role 230000
        $control = $role -in 'threads', 'helpers'
        $pattern = if ($control) {
            '^controlled (1000) ([0-9]+) ([0-9]+) ([0-9]+)$'
        } elseif ($VerifyExits) {
            '^finished (0|1000) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+)$'
        } elseif ($VerifyJoins) {
            '^finished (0|1000) ([0-9]+) ([0-9]+) ([0-9]+)$'
        } else {
            '^finished (0|1000) ([0-9]+)$'
        }
        if ($line -cnotmatch $pattern) { throw "Invalid $role result." }
        $result = $record.outcomes[$role]
        $result.cycles = [int]$Matches[1]
        $result.duration_ms = [long]$Matches[2]
        if ($control) {
            $result.thread_joins = [int]$Matches[3]
            $result.helper_waits = [int]$Matches[4]
        } elseif ($VerifyJoins) {
            $result.reader_joins = [int]$Matches[3]
            $result.validation_joins = [int]$Matches[4]
        }
        if ($VerifyExits -and !$control) {
            $result.client_reaps = [int]$Matches[5]
            $result.validation_reaps = [int]$Matches[6]
        }
        if (($role -eq 'idle' -and $result.cycles -ne 0) -or
            ($role -ne 'idle' -and $result.cycles -ne 1000)) { throw 'Wrong workload.' }
    }
    $record.stage = 'final'
    foreach ($second in 240, 245, 250) { Save-Sample $second 'final' }
    $record.stage = 'exit'
    foreach ($role in $workers.Keys) {
        $proc = $workers[$role]
        $proc.StandardInput.WriteLine('stop')
        $proc.StandardInput.Close()
        if (!$proc.WaitForExit(10000) -or $proc.ExitCode -ne 0) { throw "Unclean $role exit." }
        $record.outcomes[$role].exit_code = $proc.ExitCode
    }
    if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $hash) {
        throw 'Worker executable changed.'
    }
    $record.stage = 'completed'
} finally {
    foreach ($proc in $workers.Values) {
        try {
            if (!$proc.HasExited) {
                $proc.Kill($true)
                $null = $proc.WaitForExit(10000)
            }
        } finally { $proc.Dispose() }
    }
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Depth 8))
        $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
}

# Keep all samples, even if the endpoint comparison fails. Never subtract
# the control's drift from the active worker or resample until counts match.
foreach ($role in $workers.Keys) {
    $result = $record.outcomes[$role]
    if ($role -ne 'idle' -and $result.duration_ms -le 0) { throw "Invalid $role duration." }
    if ($role -in 'threads', 'helpers') {
        $joins = if ($role -eq 'threads') { 4000 } else { 0 }
        $waits = if ($role -eq 'helpers') { 2000 } else { 0 }
        if ($result.thread_joins -ne $joins -or $result.helper_waits -ne $waits) {
            throw "Wrong $role control totals."
        }
    } else {
        if ($VerifyJoins -and ($result.reader_joins -ne 3 * $result.cycles -or
                $result.validation_joins -ne $result.cycles)) {
            throw "Missing or unexpected $role thread joins."
        }
        if ($VerifyExits -and ($result.client_reaps -ne $result.cycles -or
                $result.validation_reaps -ne $result.cycles)) {
            throw "Missing or unexpected $role process exits."
        }
    }
    $baseline = $samples | Where-Object phase -eq 'baseline' | Select-Object -First 1
    foreach ($sample in $samples) {
        $lag = $sample[$role].elapsed_ms - 1000 * $sample.scheduled_s
        if ($lag -lt 0 -or $lag -gt 1000) { throw "Off-schedule $role measurement." }
        if ($sample.phase -in 'baseline', 'final') {
            if ($VerifyExits -and ($sample[$role].captured_ms -lt $sample[$role].elapsed_ms -or
                    $sample[$role].captured_ms -gt 1000 * ($sample.scheduled_s + 1))) {
                throw "Off-schedule $role handle classification."
            }
            if ($sample[$role].handles -ne $baseline[$role].handles -or
                $sample[$role].threads -ne $baseline[$role].threads) {
                throw "Unstable or unequal $role endpoint counts."
            }
            if ($HandleTypes) {
                $groups = $sample[$role].by_type
                if (($groups.Values | Measure-Object -Sum).Sum -ne $sample[$role].handles) {
                    throw "Concurrent change during $role snapshot."
                }
                foreach ($group in $groups.Keys) {
                    if ($groups[$group] -ne $baseline[$role].by_type[$group]) {
                        throw "Unstable or unequal $role handle types."
                    }
                }
                if ($ClassifyThreads) {
                    $targets = $sample[$role].thread_handles
                    if (($targets.Values | Measure-Object -Sum).Sum -ne $groups.thread) {
                        throw "Inconsistent $role thread handle totals."
                    }
                    if ($targets.exited -gt 0 -or $targets.unknown -gt 0) {
                        throw "Exited or uncertain $role thread handle targets."
                    }
                    foreach ($target in $targets.Keys) {
                        if ($targets[$target] -ne $baseline[$role].thread_handles[$target]) {
                            throw "Unstable or unequal $role thread handle targets."
                        }
                    }
                }
            }
        }
    }
}
Write-Output 'All workers retained identical handle and thread counts across all endpoint samples.'
