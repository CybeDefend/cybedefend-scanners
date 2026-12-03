// Annotated test file for csharp-host-header-link-poisoning. Deliberately vulnerable: do not run.
using System.Net.Mail;
using System.Text;
using Microsoft.AspNetCore.Identity.UI.Services;
using Microsoft.AspNetCore.Mvc;
using MimeKit;

namespace Shop.Pages.Account
{
    public class ForgotPasswordController : Controller
    {
        private readonly IEmailSender _emailSender;
        private readonly AppOptions _options;

        [HttpPost]
        public async Task<IActionResult> ForgotPassword(string email)
        {
            var user = await _userManager.FindByEmailAsync(email);
            var code = await _userManager.GeneratePasswordResetTokenAsync(user);
            var callbackUrl = Url.Page("/Account/ResetPassword", pageHandler: null, values: new { area = "Identity", code }, protocol: Request.Scheme);
            // ruleid: csharp-host-header-link-poisoning
            await _emailSender.SendEmailAsync(email, "Reset Password", $"Please reset your password by <a href='{callbackUrl}'>clicking here</a>.");
            var confirm = Url.Action("ConfirmEmail", "Account", new { userId = user.Id, code }, Request.Scheme);
            // ruleid: csharp-host-header-link-poisoning
            await SendConfirmationEmailAsync(email, confirm);
            var link = $"{Request.Scheme}://{Request.Host}/invite/{code}";
            // ruleid: csharp-host-header-link-poisoning
            var message = new MailMessage("noreply@example.com", email, "Invite", link);
            var builder = new BodyBuilder();
            // ruleid: csharp-host-header-link-poisoning
            builder.HtmlBody = "<a href=\"https://" + Request.Headers["X-Forwarded-Host"] + "/verify\">Verify</a>";

            var safeUrl = Url.Page("/Account/ResetPassword", pageHandler: null, values: new { code }, protocol: "https", host: _options.PublicHost);
            // ok: csharp-host-header-link-poisoning
            await _emailSender.SendEmailAsync(email, "Reset Password", $"<a href='{safeUrl}'>Reset</a>");
            // ok: csharp-host-header-link-poisoning
            await _emailSender.SendEmailAsync(email, "Reset Password", $"<a href='{_options.BaseUrl}/reset?code={code}'>Reset</a>");
            var relative = Url.Action("ConfirmEmail", "Account", new { code });
            // ok: csharp-host-header-link-poisoning
            await SendConfirmationEmailAsync(email, _options.BaseUrl + relative);
            var byGenerator = _linkGenerator.GetUriByAction(HttpContext, "Accept", "Invite", new { code });
            // ruleid: csharp-host-header-link-poisoning
            await _emailSender.SendEmailAsync(email, "Invite", byGenerator);
            // ok: csharp-host-header-link-poisoning
            _logger.LogInformation("Reset requested on {Host}", Request.Host);
            // ok: csharp-host-header-link-poisoning
            return Redirect($"{Request.Scheme}://{Request.Host}/done");
        }
    }
}

// ---- Adversarial cases ----
public class Adv5HostHeaderLinkPoisoningController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5H1(string email) {
    // ruleid: csharp-host-header-link-poisoning
    var link = $"{Request.Scheme}://{Request.Host}/reset?token=abc"; SendMail(email, link); return Ok(); }
  public IActionResult Adv5H2(string email) {
    // ok: csharp-host-header-link-poisoning
    var link = Url.Action("Reset", "Account", new { token = "abc" }, "https", _cfg["PublicHost"]); SendMail(email, link); return Ok(); }
}
