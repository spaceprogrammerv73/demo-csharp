using System;
using System.Diagnostics;
using log4net;
using System.Reflection;
using System.IO;
using System.Threading;
using System.Collections.Generic;
using System.Security;

namespace OWASP.WebGoat.NET.App_Code
{
    public class Util
    {
        private static readonly ILog log = LogManager.GetLogger(MethodBase.GetCurrentMethod().DeclaringType);
        
        public static int RunProcessWithInput(string cmd, string args, string input)
        {
            // Input validation for command
            if (string.IsNullOrWhiteSpace(cmd))
            {
                throw new ArgumentException("Command cannot be null or empty", nameof(cmd));
            }

            // Whitelist allowed commands - only allow specific, safe commands
            var allowedCommands = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "sqlite3",
                "mysql",
                // Add other allowed commands as needed
            };

            string commandName = Path.GetFileName(cmd);
            if (!allowedCommands.Contains(commandName))
            {
                throw new SecurityException($"Command '{commandName}' is not allowed");
            }

            // Validate the command file exists and is in expected location
            if (!File.Exists(cmd))
            {
                throw new FileNotFoundException($"Command file not found: {cmd}");
            }

            // Sanitize arguments - remove or escape dangerous characters
            if (!string.IsNullOrEmpty(args))
            {
                // Remove potentially dangerous characters
                var dangerousChars = new[] { ';', '|', '&', '$', '`', '\n', '\r' };
                if (args.IndexOfAny(dangerousChars) >= 0)
                {
                    throw new ArgumentException("Arguments contain potentially dangerous characters", nameof(args));
                }
            }

            // Validate input file path
            if (string.IsNullOrWhiteSpace(input))
            {
                throw new ArgumentException("Input file path cannot be null or empty", nameof(input));
            }

            if (!File.Exists(input))
            {
                throw new FileNotFoundException($"Input file not found: {input}");
            }

            ProcessStartInfo startInfo = new ProcessStartInfo
            {
                WorkingDirectory = Settings.RootDir,
                FileName = cmd,
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
            };

            using (Process process = new Process())
            {
                process.EnableRaisingEvents = true;
                process.StartInfo = startInfo;

                process.OutputDataReceived += (sender, e) => {
                    if (e.Data != null)
                        log.Info(e.Data);
                };

                process.ErrorDataReceived += (sender, e) =>
                {
                    if (e.Data != null)
                        log.Error(e.Data);
                };

                AutoResetEvent are = new AutoResetEvent(false);

                process.Exited += (sender, e) => 
                {
                    Thread.Sleep(1000);
                    are.Set();
                    log.Info("Process exited");

                };

                process.Start();

                using (StreamReader reader = new StreamReader(new FileStream(input, FileMode.Open)))
                {
                    string line;
                    string replaced;
                    while ((line = reader.ReadLine()) != null)
                    {
                        if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                            replaced = line.Replace("DB_Scripts/datafiles/", "DB_Scripts\\\\datafiles\\\\");
                        else
                            replaced = line;

                        log.Debug("Line: " + replaced);

                        process.StandardInput.WriteLine(replaced);
                    }
                }
    
                process.StandardInput.Close();
    

                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
    
                //NOTE: Looks like we have a mono bug: https://bugzilla.xamarin.com/show_bug.cgi?id=6291
                //have a wait time for now.
                
                are.WaitOne(10 * 1000);

                if (process.HasExited)
                    return process.ExitCode;
                else //WTF? Should have exited dammit!
                {
                    process.Kill();
                    return 1;
                }
            }
        }
    }
}

