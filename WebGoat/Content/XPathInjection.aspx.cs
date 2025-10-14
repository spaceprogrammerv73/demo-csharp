using System;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using System.Web.UI;
using System.Web.UI.WebControls;
using System.Xml;
using System.Xml.XPath;
using System.Text.RegularExpressions;

namespace OWASP.WebGoat.NET
{
    public partial class XPathInjection : System.Web.UI.Page
    {
        // Make into actual lesson
        private string xml = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><sales><salesperson><name>David Palmer</name><city>Portland</city><state>or</state><ssn>123-45-6789</ssn></salesperson><salesperson><name>Jimmy Jones</name><city>San Diego</city><state>ca</state><ssn>555-45-6789</ssn></salesperson><salesperson><name>Tom Anderson</name><city>New York</city><state>ny</state><ssn>444-45-6789</ssn></salesperson><salesperson><name>Billy Moses</name><city>Houston</city><state>tx</state><ssn>333-45-6789</ssn></salesperson></sales>";
        
        // Valid state codes for whitelist validation
        private readonly HashSet<string> validStates = new HashSet<string> { "ca", "or", "ny", "tx" };
        
        protected void Page_Load(object sender, EventArgs e)
        {
            if (Request.QueryString["state"] != null)
            {
                FindSalesPerson(Request.QueryString["state"]);
            }
        }

        private void FindSalesPerson(string state)
        {
            // Input validation: Check if state is valid
            if (!IsValidState(state))
            {
                // Log the potential attack attempt
                System.Diagnostics.Debug.WriteLine($"Invalid state parameter detected: {state}");
                return;
            }

            XmlDocument xDoc = new XmlDocument();
            xDoc.LoadXml(xml);
            
            // Use XPath with parameterized approach - create XPathNavigator for safer querying
            XPathNavigator navigator = xDoc.CreateNavigator();
            
            // Build XPath query safely by escaping the input
            string safeState = EscapeXPathString(state);
            string xpathQuery = string.Format("//salesperson[state='{0}']", safeState);
            
            XPathNodeIterator iterator = navigator.Select(xpathQuery);
            
            if (iterator.Count > 0)
            {
                // Process results safely
                while (iterator.MoveNext())
                {
                    // Safe processing of results
                }
            }
        }

        /// <summary>
        /// Validates the state parameter against a whitelist of allowed values
        /// </summary>
        /// <param name="state">The state parameter to validate</param>
        /// <returns>True if the state is valid, false otherwise</returns>
        private bool IsValidState(string state)
        {
            if (string.IsNullOrWhiteSpace(state))
                return false;

            // Whitelist validation - only allow known state codes
            return validStates.Contains(state.ToLowerInvariant());
        }

        /// <summary>
        /// Escapes special XPath characters to prevent injection
        /// </summary>
        /// <param name="input">The input string to escape</param>
        /// <returns>The escaped string safe for XPath queries</returns>
        private string EscapeXPathString(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Escape single quotes by replacing them with proper XPath escaping
            if (input.Contains("'"))
            {
                // If the string contains single quotes, we need to use concat() function
                var parts = input.Split('\'');
                var escapedParts = new List<string>();
                
                for (int i = 0; i < parts.Length; i++)
                {
                    if (i > 0)
                        escapedParts.Add("\"'\""); // Add the single quote as a double-quoted string
                    
                    if (!string.IsNullOrEmpty(parts[i]))
                        escapedParts.Add($"'{parts[i]}'");
                }
                
                return $"concat({string.Join(",", escapedParts)})";
            }
            
            // For strings without single quotes, just wrap in single quotes
            return input;
        }
    }
}

