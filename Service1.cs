using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace TEK4_Service
{
    public partial class Service1 : ServiceBase
    {
        private Thread _workerThread;
        private volatile bool _running;

        private readonly string _programFolder =
            @"C:\TEK4\TEK4Programs";

        // CHANGE THIS BEFORE PUBLISHING
        private const string ServiceSecret =
            "CHANGE_THIS_TO_A_LONG_RANDOM_SECRET_2026";

        private string _currentRole = "Operator";

        public Service1()
        {
            InitializeComponent();

            ServiceName = "TEK4_Service";
        }

        protected override void OnStart(string[] args)
        {
            _running = true;

            try
            {
                if (!Directory.Exists(_programFolder))
                {
                    Directory.CreateDirectory(_programFolder);
                }
            }
            catch (Exception ex)
            {
                WriteError(
                    "Unable to create program folder: " +
                    ex.ToString());
            }

            WriteInfo("===============================");
            WriteInfo("TEK4 SERVICE STARTED");
            WriteInfo(
                "Running as: " +
                WindowsIdentity.GetCurrent().Name);
            WriteInfo(
                "Protected folder: " +
                _programFolder);
            WriteInfo(
                "Current role: " +
                _currentRole);
            WriteInfo("===============================");

            _workerThread = new Thread(ListenLoop);
            _workerThread.IsBackground = true;
            _workerThread.Start();
        }

        protected override void OnStop()
        {
            _running = false;

            try
            {
                if (_workerThread != null)
                {
                    _workerThread.Join(2000);
                }
            }
            catch
            {
            }

            WriteInfo("TEK4 SERVICE STOPPED");
        }

        private void ListenLoop()
        {
            while (_running)
            {
                try
                {
                    PipeSecurity pipeSecurity =
                        new PipeSecurity();

                    pipeSecurity.AddAccessRule(
                        new PipeAccessRule(
                            new SecurityIdentifier(
                                WellKnownSidType.AuthenticatedUserSid,
                                null),
                            PipeAccessRights.ReadWrite,
                            AccessControlType.Allow));

                    using (NamedPipeServerStream pipe =
                        new NamedPipeServerStream(
                            "TEK4SecurityPipe",
                            PipeDirection.InOut,
                            1,
                            PipeTransmissionMode.Byte,
                            PipeOptions.None,
                            4096,
                            4096,
                            pipeSecurity))
                    {
                        WriteInfo(
                            "Waiting for TEK4 client...");

                        pipe.WaitForConnection();

                        WriteInfo(
                            "TEK4 client connected.");

                        using (StreamReader reader =
                            new StreamReader(
                                pipe,
                                Encoding.UTF8,
                                false,
                                4096,
                                true))
                        using (StreamWriter writer =
                            new StreamWriter(
                                pipe,
                                new UTF8Encoding(false),
                                4096,
                                true))
                        {
                            writer.AutoFlush = true;

                            string request =
                                reader.ReadLine();

                            if (string.IsNullOrWhiteSpace(request))
                            {
                                writer.WriteLine("DENIED");
                                continue;
                            }

                            WriteInfo(
                                "Request received: " +
                                request);

                            SecurityIdentifier clientSid = null;
                            string clientName = null;

                            try
                            {
                                pipe.RunAsClient(delegate
                                {
                                    WindowsIdentity identity =
                                        WindowsIdentity.GetCurrent();

                                    if (identity != null)
                                    {
                                        clientSid = identity.User;
                                        clientName = identity.Name;
                                    }
                                });
                            }
                            catch (Exception ex)
                            {
                                WriteError(
                                    "CLIENT IMPERSONATION FAILED | " +
                                    ex.ToString());
                            }

                            WriteInfo(
                                "TEK4 CLIENT WINDOWS USER: " +
                                (clientName ?? "NULL"));

                            WriteInfo(
                                "TEK4 CLIENT SID: " +
                                (clientSid != null
                                    ? clientSid.Value
                                    : "NULL"));

                            string response =
                                ProcessRequest(
                                    request);

                            writer.WriteLine(response);

                            WriteInfo(
                                "Response: " +
                                response);
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (_running)
                    {
                        WriteError(
                            "PIPE ERROR: " +
                            ex.ToString());
                    }

                    Thread.Sleep(1000);
                }
            }
        }

        private string ProcessRequest(
    string request)
        {
            try
            {
                string[] parts =
                    request.Split('|');

                if (parts.Length != 4)
                {
                    WriteWarn(
                        "Invalid request format.");

                    return "DENIED";
                }

                string command = parts[0];
                string secret = parts[1];
                string role = parts[2];
                string windowsUsername = parts[3];

                // -----------------------------------------
                // SECRET CHECK
                // -----------------------------------------

                if (!string.Equals(
                        secret,
                        ServiceSecret,
                        StringComparison.Ordinal))
                {
                    WriteWarn(
                        "Authentication failed.");

                    return "DENIED";
                }

                // -----------------------------------------
                // NORMALISE ROLE
                // -----------------------------------------

                role = role.Trim();

                windowsUsername = windowsUsername.Trim();

                SecurityIdentifier userSid;

                try
                {
                    NTAccount account =
                        new NTAccount(windowsUsername);

                    userSid =
                        (SecurityIdentifier)account.Translate(
                            typeof(SecurityIdentifier));

                    WriteInfo(
                        "WINDOWS USER: " +
                        windowsUsername);

                    WriteInfo(
                        "WINDOWS USER SID: " +
                        userSid.Value);
                }
                catch (Exception ex)
                {
                    WriteError(
                        "WINDOWS USER SID FAILED | " +
                        windowsUsername +
                        " | " +
                        ex.ToString());

                    return "DENIED";
                }

                // -----------------------------------------
                // VALID ROLE
                // -----------------------------------------

                if (!IsValidRole(role))
                {
                    WriteWarn(
                        "Invalid role received: " +
                        role);

                    return "DENIED";
                }

                // -----------------------------------------
                // SET CURRENT ROLE
                // -----------------------------------------

                if (string.Equals(
                        command,
                        "SETROLE",
                        StringComparison.OrdinalIgnoreCase))
                {
                    _currentRole = role;

                    bool allowWrite =
                        IsProgramEditingAllowed(role);

                    WriteInfo(
                        "SETTING PROGRAM FOLDER ACCESS | " +
                        "Role=" +
                        _currentRole +
                        " | AllowWrite=" +
                        allowWrite);

                    SetProgramFolderAccess(
                        allowWrite,
                        userSid);

                    WriteInfo(
                        "CURRENT ROLE SET: " +
                        _currentRole +
                        " | AllowWrite=" +
                        allowWrite);

                    if (allowWrite)
                    {
                        return "ALLOWED";
                    }

                    return "DENIED";
                }
                // -----------------------------------------
                // CHECK PERMISSION
                // -----------------------------------------

                if (string.Equals(
                        command,
                        "CHECK",
                        StringComparison.OrdinalIgnoreCase))
                {
                    bool allowed =
                        IsProgramEditingAllowed(role);

                    WriteInfo(
                        "PERMISSION CHECK | " +
                        "Role=" + role +
                        " | Allowed=" + allowed);

                    if (allowed)
                    {
                        return "ALLOWED";
                    }

                    return "DENIED";
                }

                WriteWarn(
                    "Unknown command: " +
                    command);

                return "DENIED";
            }
            catch (Exception ex)
            {
                WriteError(
                    "REQUEST ERROR: " +
                    ex.ToString());

                return "DENIED";
            }
        }

        private void SetProgramFolderAccess(
    bool allowWrite,
    SecurityIdentifier accountSid)
        {
            try
            {
                if (!Directory.Exists(_programFolder))
                    Directory.CreateDirectory(_programFolder);

                if (accountSid == null)
                {
                    WriteError(
                        "PROGRAM FOLDER ACCESS FAILED | " +
                        "Client SID is null.");

                    return;
                }

                DirectorySecurity security =
                    Directory.GetAccessControl(_programFolder);

                FileSystemAccessRule writeRule =
                    new FileSystemAccessRule(
                        accountSid,
                        FileSystemRights.Write |
                        FileSystemRights.Delete |
                        FileSystemRights.CreateFiles |
                        FileSystemRights.CreateDirectories,
                        InheritanceFlags.ContainerInherit |
                        InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Deny);

                security.RemoveAccessRule(writeRule);

                if (!allowWrite)
                {
                    security.AddAccessRule(writeRule);
                }

                Directory.SetAccessControl(
                    _programFolder,
                    security);

                WriteInfo(
                    "PROGRAM FOLDER ACCESS CHANGED | " +
                    "AllowWrite=" +
                    allowWrite +
                    " | UserSID=" +
                    accountSid.Value);
            }
            catch (Exception ex)
            {
                WriteError(
                    "PROGRAM FOLDER ACCESS FAILED | " +
                    ex.ToString());
            }
        }

        private static bool IsValidRole(string role)
        {
            return
                string.Equals(
                    role,
                    "Admin",
                    StringComparison.OrdinalIgnoreCase)
                ||
                string.Equals(
                    role,
                    "Engineer",
                    StringComparison.OrdinalIgnoreCase)
                ||
                string.Equals(
                    role,
                    "Operator",
                    StringComparison.OrdinalIgnoreCase)
                ||
                string.Equals(
                    role,
                    "Maintenance",
                    StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsProgramEditingAllowed(
            string role)
        {
            return
                string.Equals(
                    role,
                    "Admin",
                    StringComparison.OrdinalIgnoreCase)
                ||
                string.Equals(
                    role,
                    "Engineer",
                    StringComparison.OrdinalIgnoreCase);
        }

        private void WriteInfo(string message)
        {
            try
            {
                EventLog.WriteEntry(
                    message,
                    EventLogEntryType.Information);
            }
            catch
            {
            }
        }

        private void WriteWarn(string message)
        {
            try
            {
                EventLog.WriteEntry(
                    message,
                    EventLogEntryType.Warning);
            }
            catch
            {
            }
        }

        private void WriteError(string message)
        {
            try
            {
                EventLog.WriteEntry(
                    message,
                    EventLogEntryType.Error);
            }
            catch
            {
            }
        }
    }
}