using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace JotGuard.Security;

// build and read the identity stored in the auth cookie
public static class UserClaims
{
    // CLAIMS PRINCIPAL handles building user identity (requires userId, username)
    // RETURNS: userIdentity of type ClaimsPrincipal
    public static ClaimsPrincipal CreateClaimsPrincipal(int userId, string username)
    {
        // build userIdentity as ClaimsIdentity
        var userIdentity = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, userId.ToString()),    // name identifier = userId
                new Claim(ClaimTypes.Name, username)                        // name = username
            ],
            CookieAuthenticationDefaults.AuthenticationScheme
        );

        return new ClaimsPrincipal(userIdentity);
    }


    // READS SIGNED-IN USER'S ID
    // RETURNS: false if missing or not valid
    public static bool GetUserId(ClaimsPrincipal principal, out int userId)
    {
        // must be nullable to return if missing/not valid
        string? value = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        return int.TryParse(value, out userId);
    }
}
