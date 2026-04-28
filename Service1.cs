using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TEK4_Service
{
    public partial class Service1 : ServiceBase
    {
        private Thread _workerThread;
        private bool _running = true;

        private readonly string _programFolder = @"C:\TEK4\TEK4Programs";

        public Service1()
        {
            InitializeComponent();

            try
            {
                if (!EventLog.SourceExists("TEK4_Service"))
                    EventLog.CreateEventSource("TEK4_Service", "Application");

                EventLog.Source = "TEK4_Service";
                EventLog.Log = "Application";
            }
            catch { }
        }

        protected override void OnStart(string[] args)
        {
            Directory.CreateDirectory(_programFolder);

            _running = true;

            _workerThread = new Thread(ListenLoop);
            _workerThread.IsBackground = true;
            _workerThread.Start();

            WriteInfo("TEK4 File Service started.");
        }

        protected override void OnStop()
        {
            _running = false;

            try
            {
                _workerThread?.Join(2000);
            }
            catch { }

            WriteInfo("TEK4 File Service stopped.");
        }

        private void ListenLoop()
        {
            while (_running)
            {
                try
                {
                    var pipeSecurity = new PipeSecurity();
                    pipeSecurity.AddAccessRule(
                        new PipeAccessRule(
                            new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                            PipeAccessRights.ReadWrite,
                            AccessControlType.Allow));

                    using (var pipe = new NamedPipeServerStream(
                        "TEK4Pipe",
                        PipeDirection.In,
                        1,
                        PipeTransmissionMode.Message,
                        PipeOptions.None,
                        0,
                        0,
                        pipeSecurity))
                    {
                        pipe.WaitForConnection();

                        using (var reader = new StreamReader(pipe, Encoding.UTF8))
                        {
                            string data = reader.ReadLine();

                            if (string.IsNullOrWhiteSpace(data))
                                continue;

                            // 🔥 COMMAND HANDLING FIRST
                            if (data.StartsWith("DELETE|"))
                            {
                                HandleDelete(data);
                                continue;
                            }

                            if (data.StartsWith("RENAME|"))
                            {
                                HandleRename(data);
                                continue;
                            }

                            // =========================
                            // EXISTING WRITE LOGIC
                            // =========================

                            int sep = data.IndexOf('|');

                            if (sep <= 0)
                            {
                                WriteWarn("Invalid pipe message format");
                                continue;
                            }

                            string name = data.Substring(0, sep);
                            string encoded = data.Substring(sep + 1);

                            string content;

                            try
                            {
                                byte[] bytes = Convert.FromBase64String(encoded);
                                content = Encoding.UTF8.GetString(bytes);
                            }
                            catch (Exception ex)
                            {
                                WriteError("Base64 decode failed: " + ex.Message);
                                continue;
                            }

                            string path = Path.Combine(_programFolder, name + ".nc");

                            try
                            {
                                File.WriteAllText(path, content, new UTF8Encoding(false));

                                string preview = content.Length > 100
                                    ? content.Substring(0, 100)
                                    : content;

                                WriteInfo($"WRITE OK | {name} | {preview.Replace("\n", " ")}");
                            }
                            catch (Exception ex)
                            {
                                WriteError("File write failed: " + ex.Message);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    WriteError("Pipe error: " + ex.Message);
                    Thread.Sleep(1000);
                }
            }
        }

        private void WriteInfo(string msg)
        {
            try { EventLog.WriteEntry(msg, EventLogEntryType.Information); } catch { }
        }
        private void HandleDelete(string data)
        {
            try
            {
                string path = data.Substring("DELETE|".Length);

                if (!File.Exists(path))
                {
                    WriteWarn($"DELETE FAILED | File not found: {path}");
                    return;
                }

                File.Delete(path);

                WriteInfo($"DELETE OK | {path}");
            }
            catch (Exception ex)
            {
                WriteError("DELETE FAILED: " + ex.Message);
            }
        }
        private void WriteWarn(string msg)
        {
            try { EventLog.WriteEntry(msg, EventLogEntryType.Warning); } catch { }
        }

        private void WriteError(string msg)
        {
            try { EventLog.WriteEntry(msg, EventLogEntryType.Error); } catch { }
        }
        private void HandleRename(string data)
        {
            try
            {
                var parts = data.Split('|');

                if (parts.Length != 3)
                {
                    WriteWarn("RENAME FAILED | Invalid format");
                    return;
                }

                string oldPath = parts[1];
                string newPath = parts[2];

                if (!File.Exists(oldPath))
                {
                    WriteWarn($"RENAME FAILED | File not found: {oldPath}");
                    return;
                }

                if (File.Exists(newPath))
                {
                    WriteWarn($"RENAME FAILED | Target exists: {newPath}");
                    return;
                }

                File.Move(oldPath, newPath);

                WriteInfo($"RENAME OK | {oldPath} -> {newPath}");
            }
            catch (Exception ex)
            {
                WriteError("RENAME FAILED: " + ex.Message);
            }
        }
    }
}