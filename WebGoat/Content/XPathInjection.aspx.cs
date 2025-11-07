using System;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using System.Web.UI;
using System.Web.UI.WebControls;
using System.Xml;
using System.Xml.XPath;

namespace OWASP.WebGoat.NET
{
    public partial class XPathInjection : System.Web.UI.Page
    {
        // Make into actual lesson
        private string xml = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><sales><salesperson><name>David Palmer</name><city>Portland</city><state>or</state><ssn>123-45-6789</ssn></salesperson><salesperson><name>Jimmy Jones</name><city>San Diego</city><state>ca</state><ssn>555-45-6789</ssn></salesperson><salesperson><name>Tom Anderson</name><city>New York</city><state>ny</state><ssn>444-45-6789</ssn></salesperson><salesperson><name>Billy Moses</name><city>Houston</city><state>tx</state><ssn>333-45-6789</ssn></salesperson></sales>";
        protected void Page_Load(object sender, EventArgs e)
        {
            if (Request.QueryString["state"] != null)
            {
                FindSalesPerson(Request.QueryString["state"]);
            }
        }

        private void FindSalesPerson(string state)
        {
            // Sanitize input to prevent XPath injection
            if (string.IsNullOrEmpty(state))
            {
                return;
            }
            
            // Remove any characters that could be used for XPath injection
            string sanitizedState = SanitizeXPathInput(state);
            
            XmlDocument xDoc = new XmlDocument();
            xDoc.LoadXml(xml);
            
            // Use a safer approach: iterate through nodes instead of building dynamic XPath
            XmlNodeList allSalesPersons = xDoc.SelectNodes("//salesperson");
            List<XmlNode> matchingNodes = new List<XmlNode>();
            
            foreach (XmlNode node in allSalesPersons)
            {
                XmlNode stateNode = node.SelectSingleNode("state");
                if (stateNode != null && stateNode.InnerText.Equals(sanitizedState, StringComparison.OrdinalIgnoreCase))
                {
                    matchingNodes.Add(node);
                }
            }
            
            if (matchingNodes.Count > 0)
            {

            }

        }
        
        private string SanitizeXPathInput(string input)
        {
            // Remove characters commonly used in XPath injection attacks
            // Allow only alphanumeric characters and basic punctuation
            string sanitized = System.Text.RegularExpressions.Regex.Replace(input, @"[^\w\s-]", "");
            
            // Limit length to prevent potential DoS
            if (sanitized.Length > 50)
            {
                sanitized = sanitized.Substring(0, 50);
            }
            
            return sanitized.Trim();
        }
    }
}

