using System;
using System.IO;
using System.Runtime.InteropServices;

namespace Optimizer {
    internal static class InstallerTrust {
        // WinVerifyTrust checks the Authenticode signature, certificate chain and revocation.
        // Keep the returned lock until the installer exits to prevent replacement after verification.
        internal static FileStream OpenVerified(string path)
        {
            var fileLock = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            try
            {
                Verify(path);
                return fileLock;
            }
            catch
            {
                fileLock.Dispose();
                throw;
            }
        }

        private static void Verify(string path)
        {
            var file = new TrustFile {
                Size = (uint)Marshal.SizeOf(typeof(TrustFile)), Path = Path.GetFullPath(path)
            };
            IntPtr filePointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TrustFile)));
            bool marshalled = false;
            var data = new TrustData {
                Size = (uint)Marshal.SizeOf(typeof(TrustData)), UIChoice = 2,
                RevocationChecks = 1, UnionChoice = 1, File = filePointer, StateAction = 1
            };
            Guid action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            try
            {
                Marshal.StructureToPtr(file, filePointer, false);
                marshalled = true;
                int result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                if (result != 0)
                    throw new InvalidDataException("Automatic installation requires a valid, trusted publisher signature. " +
                        "Verification failed (0x" + unchecked((uint)result).ToString("X8") + ").");
            }
            finally
            {
                data.StateAction = 2;
                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                if (marshalled) Marshal.DestroyStructure(filePointer, typeof(TrustFile));
                Marshal.FreeHGlobal(filePointer);
            }
        }

        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TrustFile {
            public uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] public string Path;
            public IntPtr Handle;
            public IntPtr KnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TrustData {
            public uint Size;
            public IntPtr PolicyCallback;
            public IntPtr SIPClientData;
            public uint UIChoice;
            public uint RevocationChecks;
            public uint UnionChoice;
            public IntPtr File;
            public uint StateAction;
            public IntPtr StateData;
            public IntPtr URLReference;
            public uint ProviderFlags;
            public uint UIContext;
        }
    }
}
