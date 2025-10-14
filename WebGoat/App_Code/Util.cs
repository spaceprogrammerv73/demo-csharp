using System;
using System.Diagnostics;
using log4net;
using System.Reflection;
using System.IO;
using System.Threading;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace OWASP.WebGoat.NET.App_Code
{
    public class Util
    {
        private static readonly ILog log = LogManager.GetLogger(MethodBase.GetCurrentMethod().DeclaringType);
        
        // Whitelist of allowed commands to prevent command injection
        private static readonly HashSet<string> AllowedCommands = new HashSet<string>
        {
            "sqlite3.exe",
            "sqlite3",
            "sqlcmd.exe",
            "sqlcmd"
        };
        
        // Regex to validate arguments (only alphanumeric, spaces, hyphens, underscores, dots, and forward/back slashes)
        private static readonly Regex ValidArgumentPattern = new Regex(@"^[a-zA-Z0-9\s\-_.\\\/]+$", RegexOptions.Compiled);
        
        public static int RunProcessWithInput(string cmd, string args, string input)
        {
            // Validate command against whitelist
            if (string.IsNullOrWhiteSpace(cmd) || !IsCommandAllowed(cmd))
            {
                log.Error($"Command not allowed or invalid: {cmd}");
                throw new ArgumentException("Command not allowed", nameof(cmd));
            }
            
            // Validate arguments
            if (!string.IsNullOrEmpty(args) && !ValidArgumentPattern.IsMatch(args))
            {
                log.Error($"Invalid arguments detected: {args}");
                throw new ArgumentException("Invalid arguments detected", nameof(args));
            }
            
            // Validate input file path
            if (string.IsNullOrWhiteSpace(input) || !File.Exists(input))
            {
                log.Error($"Input file not found: {input}");
                throw new FileNotFoundException("Input file not found", input);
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
                        // Sanitize input to prevent command injection
                        if (ContainsDangerousContent(line))
                        {
                            log.Warn($"Dangerous content detected in line: {line}. Skipping.");
                            continue;
                        }
                        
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
        
        /// <summary>
        /// Validates if the command is in the allowed whitelist
        /// </summary>
        /// <param name="cmd">Command to validate</param>
        /// <returns>True if command is allowed, false otherwise</returns>
        private static bool IsCommandAllowed(string cmd)
        {
            string commandName = Path.GetFileName(cmd).ToLowerInvariant();
            return AllowedCommands.Contains(commandName);
        }
        
        /// <summary>
        /// Checks if content contains potentially dangerous command injection patterns
        /// </summary>
        /// <param name="content">Content to validate</param>
        /// <returns>True if dangerous content is detected</returns>
        private static bool ContainsDangerousContent(string content)
        {
            if (string.IsNullOrEmpty(content))
                return false;
                
            // Check for common command injection patterns
            string[] dangerousPatterns = {
                ";", "|", "&", "$(", "`", "<", ">", "*", "?", "[", "]"  
            };
            
            foreach (string pattern in dangerousPatterns)
            {
                if (content.Contains(pattern))
                    return true;
            }
            
            return false;
        }
    }
}

