using System;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using System.Web.UI;
using System.Web.UI.WebControls;
using OWASP.WebGoat.NET.App_Code.DB;
using OWASP.WebGoat.NET.App_Code;

namespace OWASP.WebGoat.NET.WebGoatCoins
{
    public partial class ChangePassword : System.Web.UI.Page
    {
        private IDbProvider du = Settings.CurrentDbProvider;
        
        protected void Page_Load(object sender, EventArgs e)
        {

        }

        protected void ButtonChangePassword_Click(object sender, EventArgs e)
        {
            if(txtPassword1.Text != null && txtPassword2.Text != null && txtPassword1.Text == txtPassword2.Text)
            {
                //get customer ID
                string customerNumber = "";
                if (Request.Cookies["customerNumber"] != null)
                {
                    customerNumber = Request.Cookies["customerNumber"].Value;
                }

                string output = du.UpdateCustomerPassword(int.Parse(customerNumber), txtPassword1.Text);
                
                // Don't expose sensitive information - provide generic success/error messages
                if (string.IsNullOrEmpty(output))
                {
                    labelMessage.Text = "Password updated successfully!";
                }
                else
                {
                    labelMessage.Text = "An error occurred while updating your password. Please try again.";
                }
            }
            else
            {
                labelMessage.Text = "Passwords do not match!  Please try again!";
            }

        }
    }
}