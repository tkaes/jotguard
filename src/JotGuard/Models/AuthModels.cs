namespace JotGuard.Models;

// SENT BY BROWSER on user registration
public record RegisterRequest(
    string? Username,
    string? AuthKey,
    string? KdfSalt
);

// SENT BY BROWSER on user login
public record LoginRequest(
    string? Username,
    string? AuthKey
);

// BROWSER USES to re-derive keys on login
public record SaltResponse(
    string KdfSalt
);
