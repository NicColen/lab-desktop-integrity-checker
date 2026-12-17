# Only the operator's chosen local account is queried. The collector still
# compares recorded subject SIDs offline and never looks up event subjects.
function Initialize-PilotIdentityApi {
    if ('LabIntegrity.PilotLocalUser' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace LabIntegrity {
    public sealed class PilotLocalUser {
        public string Name, Sid;
        public bool Disabled, IsAdministrator;

        [StructLayout(LayoutKind.Sequential)]
        struct UserInfo23 {
            public IntPtr Name, FullName, Comment;
            public uint Flags;
            public IntPtr Sid;
        }
        [DllImport("netapi32.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
        static extern int NetUserGetInfo(IntPtr server, string user, uint level, out IntPtr data);
        [DllImport("netapi32.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
        static extern int NetUserGetLocalGroups(IntPtr server, string user, uint level, uint flags,
            out IntPtr data, uint maxBytes, out uint read, out uint total);
        [DllImport("netapi32.dll", ExactSpelling=true)]
        static extern int NetApiBufferFree(IntPtr data);

        [DllImport("kernel32.dll", ExactSpelling=true, CharSet=CharSet.Unicode, SetLastError=true)]
        static extern bool GetComputerNameExW(int format, StringBuilder name, ref uint length);
        public static string ComputerName() {
            StringBuilder name = new StringBuilder(256);
            uint length = (uint)name.Capacity;
            if (!GetComputerNameExW(3, name, ref length)) // ComputerNameDnsFullyQualified
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return name.ToString();
        }

        public static PilotLocalUser Read(string name) {
            // A domain controller's account database is not local to a desktop.
            if (!String.Equals((string)Microsoft.Win32.Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions",
                "ProductType", null), "WinNT", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Use an authorized Windows desktop for this pilot.");

            PilotLocalUser user = new PilotLocalUser();
            IntPtr data = IntPtr.Zero;
            try {
                int status = NetUserGetInfo(IntPtr.Zero, name, 23, out data);
                if (status == 2221) throw new InvalidOperationException("Local account not found. Check the account name.");
                if (status != 0) throw new Win32Exception(status);
                UserInfo23 info = (UserInfo23)Marshal.PtrToStructure(data, typeof(UserInfo23));
                if ((info.Flags & 0x200) == 0) throw new InvalidOperationException("A normal local user account is required.");
                user.Name = Marshal.PtrToStringUni(info.Name);
                user.Sid = new SecurityIdentifier(info.Sid).Value;
                user.Disabled = (info.Flags & 2) != 0;
            } finally {
                if (data != IntPtr.Zero) NetApiBufferFree(data);
            }

            // Translate only the well-known local group SID for the installed language.
            SecurityIdentifier admins = new SecurityIdentifier("S-1-5-32-544");
            string group = admins.Translate(typeof(NTAccount)).Value;
            group = group.Substring(group.LastIndexOf('\\') + 1);
            data = IntPtr.Zero;
            try {
                // A bare username, NULL server and flags=0 select direct local memberships.
                uint read, total;
                int status = NetUserGetLocalGroups(IntPtr.Zero, name, 0, 0, out data,
                    UInt32.MaxValue, out read, out total);
                if (status != 0) throw new Win32Exception(status);
                if (read != total) throw new InvalidOperationException("Local group lookup was incomplete.");
                for (int i = 0; i < read; i++) {
                    IntPtr item = Marshal.ReadIntPtr(data, checked(i * IntPtr.Size));
                    if (String.Equals(group, Marshal.PtrToStringUni(item), StringComparison.OrdinalIgnoreCase)) {
                        user.IsAdministrator = true;
                        break;
                    }
                }
            } finally {
                if (data != IntPtr.Zero) NetApiBufferFree(data);
            }
            return user;
        }
    }
}
'@ -ErrorAction Stop
}

function Get-PilotComputerName {
    Initialize-PilotIdentityApi
    [LabIntegrity.PilotLocalUser]::ComputerName()
}

function Get-PilotLocalUser([string]$Name) {
    Initialize-PilotIdentityApi
    try { [LabIntegrity.PilotLocalUser]::Read($Name) }
    catch { throw ('Local account lookup failed. ' + $_.Exception.GetBaseException().Message) }
}

function Get-PilotIdentity([string]$Name) {
    if (!$Name -or $Name.Length -gt 20 -or $Name.Trim() -cne $Name -or $Name.EndsWith('.') -or
        $Name -match '[\p{Cc}\p{Cf}"@/\\\[\]:|<>+=;,?*]' -or $Name -match '^S-\d+-') {
        throw 'Enter just the local account name, without a computer, domain, email address or SID.'
    }
    $user = Get-PilotLocalUser -Name $Name
    if (!$user -or $user -is [array] -or ![string]::Equals($Name, $user.Name, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Could not confirm an exact local user. Check the account name.'
    }
    $sid = [string]$user.Sid
    if ($sid -cnotmatch '\AS-1-5-21-(?:[1-9][0-9]{0,9}-){3}[1-9][0-9]{3,9}\z') {
        throw 'Use the separately created company IT account. Built-in accounts are excluded.'
    }
    foreach ($number in $sid.Split('-')[4..7]) {
        if ([long]$number -gt [uint32]::MaxValue) { throw 'Invalid local account SID.' }
    }
    if ($user.Disabled -isnot [bool] -or $user.Disabled) { throw 'An enabled local account is required.' }
    if ($user.IsAdministrator -isnot [bool] -or !$user.IsAdministrator) {
        throw 'The designated account must be a direct member of the local Administrators group.'
    }
    New-Object PSObject -Property @{ Name=$user.Name; Sid=$sid }
}
