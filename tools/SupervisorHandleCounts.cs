// Optional x64 Windows diagnostic for observe_supervisors.ps1. The parent
// already owns the two test workers. There is no target lookup by name or
// PID. Keep only aggregate counts from each snapshot. Do not request
// object names, process memory, thread contexts or stacks.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class SupervisorHandleCounts
{
    // PSS_HANDLE_ENTRY layout from the Windows x64 SDK processsnapshot.h.
    // The type-specific union starts at byte 88. Read its Thread fields
    // only when the type and type-specific information are both available.
    private const int EntryBytes = 136;
    [StructLayout(LayoutKind.Explicit, Size = EntryBytes)]
    private struct Entry
    {
        [FieldOffset(8)] public uint Flags;
        [FieldOffset(12)] public uint ObjectType;
        [FieldOffset(88)] public uint ThreadExitStatus;
        [FieldOffset(104)] public uint ThreadProcessId;
        [FieldOffset(108)] public uint ThreadId;
    }

    [DllImport("kernel32.dll")]
    private static extern uint PssCaptureSnapshot(SafeProcessHandle worker, uint flags, uint context, out IntPtr snapshot);
    [DllImport("kernel32.dll")]
    private static extern uint PssWalkMarkerCreate(IntPtr allocator, out IntPtr marker);
    [DllImport("kernel32.dll")]
    private static extern uint PssWalkSnapshot(IntPtr snapshot, uint kind, IntPtr marker, out Entry entry, uint size);
    [DllImport("kernel32.dll")]
    private static extern uint PssWalkMarkerFree(IntPtr marker);
    [DllImport("kernel32.dll")]
    private static extern uint PssFreeSnapshot(IntPtr owner, IntPtr snapshot);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    private static void Check(uint code)
    {
        if (code != 0) throw new Win32Exception((int)code);
    }

    private const int TypeCount = 7;
    private const int Live = 7, Exited = 8, OtherProcess = 9, Unknown = 10;

    private static int ThreadBucket(Entry entry, uint workerId, HashSet<uint> active)
    {
        const uint haveSpecific = 0x08, stillActive = 259;
        if ((entry.Flags & haveSpecific) == 0 || entry.ThreadProcessId == 0 || entry.ThreadId == 0)
            return Unknown;
        if (entry.ThreadProcessId != workerId) return OtherProcess;

        // The thread list and PSS capture are consecutive. A transition
        // between them or a reused ID can leave the observations at odds.
        bool listed = active.Contains(entry.ThreadId);
        if (entry.ThreadExitStatus == stillActive) return listed ? Live : Unknown;
        return listed ? Unknown : Exited;
    }

    public static int[] Measure(Process worker) => Measure(worker, null);

    public static int[] Measure(Process worker, ProcessThreadCollection sampledThreads)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            worker.StartInfo.Arguments != "lifecycle::observed_supervisor --ignored --exact --nocapture --test-threads=1")
            throw new InvalidOperationException("Expected an x64 desktop test worker.");

        const uint captureHandles = 4, captureTypes = 32, walkHandles = 2, haveType = 1;
        const uint noMoreItems = 259, threadType = 2;
        var totals = new int[sampledThreads == null ? TypeCount : TypeCount + 4];
        uint workerId = 0;
        HashSet<uint> active = null;
        if (sampledThreads != null)
        {
            workerId = (uint)worker.Id;
            active = new HashSet<uint>();
            foreach (ProcessThread thread in sampledThreads) active.Add((uint)thread.Id);
        }
        IntPtr snapshot;
        Check(PssCaptureSnapshot(worker.SafeHandle, captureHandles | captureTypes, 0, out snapshot));
        try
        {
            IntPtr marker;
            Check(PssWalkMarkerCreate(IntPtr.Zero, out marker));
            try
            {
                Entry entry;
                uint code;
                while ((code = PssWalkSnapshot(snapshot, walkHandles, marker, out entry, EntryBytes)) == 0)
                {
                    uint kind = (entry.Flags & haveType) != 0 ? entry.ObjectType : 0;
                    totals[kind < TypeCount ? kind : 0]++;
                    if (kind == threadType && active != null)
                        totals[ThreadBucket(entry, workerId, active)]++;
                }
                if (code != noMoreItems) Check(code);
            }
            finally { Check(PssWalkMarkerFree(marker)); }
        }
        finally { Check(PssFreeSnapshot(GetCurrentProcess(), snapshot)); }
        return totals;
    }
}
