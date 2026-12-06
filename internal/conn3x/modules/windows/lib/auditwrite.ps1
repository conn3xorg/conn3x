# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Sets one advanced audit policy subcategory through advapi32's audit API.
# Named apart from read_audit_policy.ps1's Conn3xAuditRead, so one can't
# stand in for the other.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class Conn3xAuditWrite
{
    [StructLayout(LayoutKind.Sequential)]
    struct AuditPolicyInformation
    {
        public Guid AuditSubCategoryGuid;
        public uint AuditingInformation;
        public Guid AuditCategoryGuid;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeValue(string system, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TokenPrivileges state, uint length, IntPtr previous, IntPtr returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    static extern bool AuditSetSystemPolicy(ref AuditPolicyInformation policy, uint count);

    // Sets the subcategory's AuditingInformation: 1 audits successes, 2
    // failures, 4 neither. 0 would leave it unchanged.
    public static void Set(string subCategory, uint flags)
    {
        IntPtr token;
        // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, then SE_PRIVILEGE_ENABLED:
        // setting needs SeSecurityPrivilege, which an administrator holds
        // but doesn't have enabled.
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        try
        {
            TokenPrivileges p = new TokenPrivileges();
            p.PrivilegeCount = 1;
            p.Attributes = 0x2;
            if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out p.Luid) || !AdjustTokenPrivileges(token, false, ref p, 0, IntPtr.Zero, IntPtr.Zero))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
        }
        finally
        {
            CloseHandle(token);
        }
        AuditPolicyInformation info = new AuditPolicyInformation();
        info.AuditSubCategoryGuid = new Guid(subCategory);
        info.AuditingInformation = flags;
        if (!AuditSetSystemPolicy(ref info, 1))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }
}
'@
