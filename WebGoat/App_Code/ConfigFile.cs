using System;
using System.Collections.Generic;
using System.Text;
using System.IO;
using System.Security.Cryptography;
using System.Web.Security;
using System.Linq;

namespace OWASP.WebGoat.NET.App_Code
{
    public class ConfigFile
    {
        private string _filePath;
        
        private IDictionary<string, string> _settings = new Dictionary<string, string>();
        private IDictionary<string, string> _settingComments = new Dictionary<string, string>();
               
        private UTF8Encoding _encoding = new UTF8Encoding();
            
        private const char SPLIT_CHAR = '=';
        
        // List of sensitive keys that should be encrypted
        private static readonly HashSet<string> SensitiveKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "password", "pwd", "pass", "key", "secret", "token", "connectionstring"
        };
        
        public ConfigFile(string fileName)
        {
            _filePath = fileName;
        }
            
        //TODO: Obviously no checks for problems, so when you get time do it like bhudda.
        public void Load()
        {
            string comment = string.Empty;
            
            //It's all or nothing here buddy.
            foreach (string line in File.ReadAllLines(_filePath))
            {
                
                if (line.Length == 0)
                    continue;
                
                if (line[0] == '#')
                {
                    comment = line;
                    continue;
                }
                 
                string[] tokens = line.Split(SPLIT_CHAR);
                
                if (tokens.Length >=2)
                {
                    string key = tokens[0].ToLower();
                    string value = tokens[1];
                    
                    // Decrypt sensitive values when loading
                    if (IsSensitiveKey(key) && IsEncrypted(value))
                    {
                        value = DecryptValue(value);
                    }
                    
                    _settings[key] = value;
                    
                    if (!string.IsNullOrEmpty(comment))
                        _settingComments[key] = comment;
                }   
            
                comment = string.Empty;        
            }
        }
            
        public void Save()
        {
            using (FileStream stream = File.Create(_filePath))
            {
                byte[] data = ToByteArray();
                
                stream.Write(data, 0, data.Length);
            }
        }
            
        private byte[] ToByteArray()
        {
            StringBuilder builder = new StringBuilder();
                
            foreach (var pair in _settings)
            {
                if (_settingComments.ContainsKey(pair.Key))
                {
                    builder.Append(_settingComments[pair.Key]);
                    builder.AppendLine();
                }
                
                string value = pair.Value;
                
                // Encrypt sensitive values when saving
                if (IsSensitiveKey(pair.Key))
                {
                    value = EncryptValue(value);
                }
                
                builder.AppendFormat("{0}={1}", pair.Key, value);
                builder.AppendLine();
            }
                
            return _encoding.GetBytes(builder.ToString());
        }
            
        public string Get(string key)
        {
            key = key.ToLower();
            
            if (_settings.ContainsKey(key))
                return _settings[key];
                    
            return string.Empty;
        }
            
        public void Set(string key, string value)
        {
            _settings[key.ToLower()] = value;
        }

        public void Remove(string key)
        {
            _settings.Remove(key.ToLower());
        }
        
        /// <summary>
        /// Determines if a key represents sensitive information
        /// </summary>
        /// <param name="key">The configuration key</param>
        /// <returns>True if the key is sensitive</returns>
        private bool IsSensitiveKey(string key)
        {
            return SensitiveKeys.Any(sensitiveKey => key.ToLowerInvariant().Contains(sensitiveKey));
        }
        
        /// <summary>
        /// Encrypts a sensitive value using MachineKey protection
        /// </summary>
        /// <param name="value">Value to encrypt</param>
        /// <returns>Encrypted value with prefix</returns>
        private string EncryptValue(string value)
        {
            if (string.IsNullOrEmpty(value))
                return value;
                
            try
            {
                byte[] valueBytes = Encoding.UTF8.GetBytes(value);
                byte[] encryptedBytes = MachineKey.Protect(valueBytes, "ConfigFile");
                return "ENC:" + Convert.ToBase64String(encryptedBytes);
            }
            catch
            {
                // Fallback to original value if encryption fails
                return value;
            }
        }
        
        /// <summary>
        /// Decrypts a value that was encrypted using EncryptValue
        /// </summary>
        /// <param name="encryptedValue">Encrypted value with prefix</param>
        /// <returns>Decrypted value</returns>
        private string DecryptValue(string encryptedValue)
        {
            if (string.IsNullOrEmpty(encryptedValue) || !encryptedValue.StartsWith("ENC:"))
                return encryptedValue;
                
            try
            {
                string base64Value = encryptedValue.Substring(4); // Remove "ENC:" prefix
                byte[] encryptedBytes = Convert.FromBase64String(base64Value);
                byte[] decryptedBytes = MachineKey.Unprotect(encryptedBytes, "ConfigFile");
                return Encoding.UTF8.GetString(decryptedBytes);
            }
            catch
            {
                // Return as-is if decryption fails
                return encryptedValue;
            }
        }
        
        /// <summary>
        /// Checks if a value is encrypted
        /// </summary>
        /// <param name="value">Value to check</param>
        /// <returns>True if the value is encrypted</returns>
        private bool IsEncrypted(string value)
        {
            return !string.IsNullOrEmpty(value) && value.StartsWith("ENC:");
        }
    }
}

