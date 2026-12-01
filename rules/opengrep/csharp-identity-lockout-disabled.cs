// Annotated test file for csharp-identity-lockout-disabled. Deliberately vulnerable: do not run.
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;

namespace Samples
{
    public class LoginService
    {
        private readonly SignInManager<AppUser> _signInManager;

        public async Task<SignInResult> Login(string user, string password, bool remember)
        {
            // ruleid: csharp-identity-lockout-disabled
            return await _signInManager.PasswordSignInAsync(user, password, remember, lockoutOnFailure: false);
        }

        public async Task<SignInResult> Check(AppUser user, string password)
        {
            // ruleid: csharp-identity-lockout-disabled
            return await _signInManager.CheckPasswordSignInAsync(user, password, false);
        }

        public async Task<SignInResult> Good(string user, string password, bool remember)
        {
            // ok: csharp-identity-lockout-disabled
            return await _signInManager.PasswordSignInAsync(user, password, remember, lockoutOnFailure: true);
        }
    }
}
