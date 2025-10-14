using System;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using System.Web.UI;
using System.Web.UI.WebControls;
using System.Xml;
using System.Xml.XPath;
using System.Xml.Xsl;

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
            // Validate and sanitize input
            if (string.IsNullOrWhiteSpace(state))
                return;

            // Use parameterized XPath to prevent injection
            XmlDocument xDoc = new XmlDocument();
            xDoc.LoadXml(xml);
            
            // Create XPath expression with variable
            string xpathExpression = "//salesperson[state=$state]";
            XPathExpression xpath = XPathExpression.Compile(xpathExpression);
            
            // Create custom context with variables
            XsltArgumentList args = new XsltArgumentList();
            args.AddParam("state", string.Empty, state);
            
            CustomXPathContext context = new CustomXPathContext(new NameTable(), args);
            xpath.SetContext(context);
            
            XmlNodeList list = xDoc.SelectNodes(xpath);
            if (list.Count > 0)
            {

            }
        }

        // Custom XPath context to safely handle variables
        private class CustomXPathContext : XsltContext
        {
            private XsltArgumentList _arguments;

            public CustomXPathContext(NameTable nameTable, XsltArgumentList arguments) : base(nameTable)
            {
                _arguments = arguments;
            }

            public override IXsltContextFunction ResolveFunction(string prefix, string name, XPathResultType[] argTypes)
            {
                return null;
            }

            public override IXsltContextVariable ResolveVariable(string prefix, string name)
            {
                if (name == "state")
                {
                    return new CustomXPathVariable(name, _arguments.GetParam(name, string.Empty));
                }
                return null;
            }

            public override int CompareDocument(string baseUri, string nextbaseUri)
            {
                return 0;
            }

            public override bool PreserveWhitespace(XPathNavigator node)
            {
                return false;
            }

            public override bool Whitespace => true;
        }

        // Custom variable class for XPath context
        private class CustomXPathVariable : IXsltContextVariable
        {
            private string _name;
            private object _value;

            public CustomXPathVariable(string name, object value)
            {
                _name = name;
                _value = value;
            }

            public XPathResultType VariableType => XPathResultType.String;

            public bool IsLocal => false;

            public bool IsParam => true;

            public object Evaluate(XsltContext xsltContext)
            {
                return _value;
            }
        }
    }
}

