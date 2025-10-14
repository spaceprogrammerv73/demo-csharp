using System;
using System.Web.Security;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using System.Web.UI;
using System.Web.UI.WebControls;
using OWASP.WebGoat.NET.App_Code.DB;
using OWASP.WebGoat.NET.App_Code;
using log4net;
using System.Reflection;
using System.Net;

namespace OWASP.WebGoat.NET.WebGoatCoins
{
    public partial class CustomerLogin : System.Web.UI.Page
    {
        private IDbProvider du = Settings.CurrentDbProvider;
        ILog log = LogManager.GetLogger(MethodBase.GetCurrentMethod().DeclaringType);
        
        protected void Page_Load(object sender, EventArgs e)
        {
            PanelError.Visible = false;

            string returnUrl = Request.QueryString["ReturnUrl"];
            if (returnUrl != null)
            {
                PanelError.Visible = true;
            }
        }

        protected void ButtonLogOn_Click(object sender, EventArgs e)
        {
            string email = txtUserName.Text;
            string pwd = txtPassword.Text;

            log.Info("User " + email + " attempted to log in with password " + pwd);

            if (!du.IsValidCustomerLogin(email, pwd))
            {
                labelError.Text = "Incorrect username/password"; 
                PanelError.Visible = true;
                return;
            }
            // put ticket into the cookie
            FormsAuthenticationTicket ticket =
                        new FormsAuthenticationTicket(
                            1, //version 
                            email, //name 
                            DateTime.Now, //issueDate
                            DateTime.Now.AddDays(14), //expireDate 
                            true, //isPersistent
                            "customer", //userData (customer role)
                            FormsAuthentication.FormsCookiePath //cookiePath
            );

            string encrypted_ticket = FormsAuthentication.Encrypt(ticket); //encrypt the ticket

            // put ticket into the cookie
            HttpCookie cookie = new HttpCookie(FormsAuthentication.FormsCookieName, encrypted_ticket);

            //set expiration date
            if (ticket.IsPersistent)
                cookie.Expires = ticket.Expiration;
                
            Response.Cookies.Add(cookie);
            
            string returnUrl = Request.QueryString["ReturnUrl"];
            
            // Validate return URL to prevent open redirection attacks
            if (string.IsNullOrEmpty(returnUrl) || !IsValidReturnUrl(returnUrl))
            {
                returnUrl = "/WebGoatCoins/MainPage.aspx";
            }
                
            Response.Redirect(returnUrl);        
        }
        
        /// <summary>
        /// Validates that a return URL is safe for redirection
        /// </summary>
        /// <param name="returnUrl">The URL to validate</param>
        /// <returns>True if the URL is safe for redirection</returns>
        private bool IsValidReturnUrl(string returnUrl)
        {
            try
            {
                // Check if it's a relative URL
                if (returnUrl.StartsWith("/"))
                {
                    return true;
                }
                
                // For absolute URLs, verify they're on the same host
                Uri uri = new Uri(returnUrl, UriKind.Absolute);
                Uri requestUri = Request.Url;
                
                return uri.Host.Equals(requestUri.Host, StringComparison.OrdinalIgnoreCase) &&
                       uri.Scheme.Equals(requestUri.Scheme, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                // If URL parsing fails, it's not safe
                return false;
            }
        }
    }
}