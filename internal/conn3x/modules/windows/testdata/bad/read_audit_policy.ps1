# expect: may use Add-Type only in read_user_right.ps1
param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# auditpol prints its answer in the host's language, so this compiles a small
# type that asks advapi32's audit API, whose flags are the same everywhere.
# scripts/ps-rules.ps1 pins its text: any change to it there or here fails
# the rules.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

// Reads advanced audit policy through advapi32's audit API, whose flags are
// the same in every language. It can query a subcategory and list their
// names, and has no way to set one. The only thing it changes is this
// process's own token: the query needs SeSecurityPrivilege, which an
// administrator holds but doesn't have enabled.
public static class Conn3xAuditRead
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
    static extern bool AuditQuerySystemPolicy(ref Guid subCategory, uint count, out IntPtr policy);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    static extern bool AuditEnumerateSubCategories(IntPtr category, [MarshalAs(UnmanagedType.U1)] bool all, out IntPtr subCategories, out uint count);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    static extern bool AuditLookupSubCategoryNameW(ref Guid subCategory, out IntPtr name);

    [DllImport("advapi32.dll")]
    static extern void AuditFree(IntPtr buffer);

    [DllImport("advapi32.dll")]
    static extern bool AuditSetSystemPolicy(IntPtr policy, uint count);

    // Enables SeSecurityPrivilege in this process's token, if it holds it.
    // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, SE_PRIVILEGE_ENABLED.
    static void EnableSecurityPrivilege()
    {
        IntPtr token;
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
    }

    // The subcategory's AuditingInformation: 1 audits successes, 2 failures.
    public static uint Query(string subCategory)
    {
        EnableSecurityPrivilege();
        Guid guid = new Guid(subCategory);
        IntPtr buffer;
        if (!AuditQuerySystemPolicy(ref guid, 1, out buffer))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        try
        {
            AuditPolicyInformation info = (AuditPolicyInformation)Marshal.PtrToStructure(buffer, typeof(AuditPolicyInformation));
            if (info.AuditSubCategoryGuid != guid)
            {
                throw new InvalidOperationException("the audit API answered for " + info.AuditSubCategoryGuid + ", not " + guid);
            }
            return info.AuditingInformation;
        }
        finally
        {
            AuditFree(buffer);
        }
    }

    // Every subcategory on this computer, as "{GUID}<tab>name", the name in
    // the host's language.
    public static string[] SubCategories()
    {
        IntPtr buffer;
        uint count;
        if (!AuditEnumerateSubCategories(IntPtr.Zero, true, out buffer, out count))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        try
        {
            string[] names = new string[count];
            int size = Marshal.SizeOf(typeof(Guid));
            for (int i = 0; i < count; i++)
            {
                Guid guid = (Guid)Marshal.PtrToStructure(new IntPtr(buffer.ToInt64() + i * size), typeof(Guid));
                IntPtr name;
                if (!AuditLookupSubCategoryNameW(ref guid, out name))
                {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                }
                try
                {
                    names[i] = guid.ToString("B") + "\t" + Marshal.PtrToStringUni(name);
                }
                finally
                {
                    AuditFree(name);
                }
            }
            return names;
        }
        finally
        {
            AuditFree(buffer);
        }
    }
}
'@
# Names only when Go couldn't resolve one itself.
if ($A.list) { return @{ subcategories = @([Conn3xAuditRead]::SubCategories()) } }
@{ flags = [Conn3xAuditRead]::Query([string]$A.guid) }
