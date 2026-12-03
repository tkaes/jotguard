using Microsoft.AspNetCore.Mvc;

using JotGuard.Data;
using JotGuard.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using JotGuard.Security;

namespace JotGuard.Controllers;

// AUTH ENDPOINTS
[ApiController]
[Route("api/auth")]
public class AuthController : Controller
{
    private readonly UserRepository _users;

    public AuthController(UserRepository users)
    {
        _users = users;
    }

    
    // CREATE AN ACCOUNT (user automatically signed in)
    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterRequest request)
    {
        // try to normalize username: trim, validate, lowercase (case-insensitive)
        if (!InputVerification.NormalizeUsername(request.Username, out string username))
        {
            return Error(StatusCodes.Status400BadRequest,
                "Username must be 3-64 characters, including alphanumeric, dots, dashes, and underscores.");
        }

        // parse AuthKey and KdfSalt from base64
        if (!AuthKeyHasher.ParseAuthKey(request.AuthKey, out byte[] authKey) ||
            !InputVerification.ParseKdfSalt(request.KdfSalt, out byte[] kdfSalt))
        {
            return Error(StatusCodes.Status400BadRequest, "Malformed request.");
        }

        // hash auth key for storage
        StoredAuthKey storedAuthKey = AuthKeyHasher.Hash(authKey);

        // create user
        int? userId = await _users.CreateAsync(username, kdfSalt, storedAuthKey);
        if (userId is null)
        {
            return Error(StatusCodes.Status409Conflict, "Username taken.");
        }

        // start new session
        await StartSessionAsync(userId.Value, username);
        return Ok(new { username });
    }


    // CHECK THE SALT
    [HttpGet("salt")]
    public async Task<IActionResult> Salt([FromQuery] string? username)
    {
        // try to normalize username: trim, validate, lowercase (case-insensitive)
        if (!InputVerification.NormalizeUsername(username, out string name))
        {
            return Error(StatusCodes.Status400BadRequest, "Malformed request.");
        }

        // prevent caching of user salt
        Response.Headers.CacheControl = "no-store";

        UserRecord? user = await _users.GetUserByUsernameAsync(name);
        if (user is not null)
        {
            // return salt if found
            return Ok(new SaltResponse(Convert.ToBase64String(user.KdfSalt)));
        }
        else
        {
            // return error if no user
            return Error(StatusCodes.Status404NotFound, "User not found.");
        }
    }


    // LOGIN
    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest request)
    {
        // parse AuthKey and KdfSalt from base64
        if (!InputVerification.NormalizeUsername(request.Username, out string username) ||
            !AuthKeyHasher.ParseAuthKey(request.AuthKey, out byte[] authKey))
        {
            return Error(StatusCodes.Status400BadRequest, "Malformed request.");
        }

        UserRecord? user = await _users.GetUserByUsernameAsync(username);

        // check user exists and verify auth key
        if(user is null || !AuthKeyHasher.Verify(authKey, user.AuthKey))
        {
            return Error(StatusCodes.Status401Unauthorized, "Invalid username or password.");
        }

        await StartSessionAsync(user.UserId, user.Username);
        return Ok(new { username = user.Username });
    }


    // END THE SESSION
    [HttpPost("logout")]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return NoContent();
    }


    // HELPER TO START A SESSION
    private Task StartSessionAsync(int userId, string username)
    {
        return HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            UserClaims.CreateClaimsPrincipal(userId, username)
        );
    }

    // CREATE A STATUS CODE WITH STATUS AND MESSAGE
    private ObjectResult Error(int status, string message)
    {
        return StatusCode(status, new { error = message });
    }
}