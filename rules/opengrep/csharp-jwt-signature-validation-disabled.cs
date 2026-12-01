// Annotated test file for csharp-jwt-signature-validation-disabled. Deliberately vulnerable: do not run.
using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;

namespace Samples
{
    public class Auth
    {
        public TokenValidationParameters Unsigned()
        {
            // ruleid: csharp-jwt-signature-validation-disabled
            return new TokenValidationParameters
            {
                ValidateIssuer = true,
                RequireSignedTokens = false,
            };
        }

        public TokenValidationParameters NoCheck()
        {
            // ruleid: csharp-jwt-signature-validation-disabled
            return new TokenValidationParameters
            {
                SignatureValidator = (token, parameters) => new JwtSecurityToken(token),
            };
        }

        public void Assigned(TokenValidationParameters p)
        {
            // ruleid: csharp-jwt-signature-validation-disabled
            p.RequireSignedTokens = false;
        }

        public TokenValidationParameters Good(SecurityKey key)
        {
            // ok: csharp-jwt-signature-validation-disabled
            return new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = key,
                RequireSignedTokens = true,
            };
        }
    }
}
