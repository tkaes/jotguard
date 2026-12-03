namespace JotGuard.Models;

// BROWSER-SIDE note model
public record NoteRequest(
    string? Ciphertext,
    string? Nonce
);

// BROWSER-SIDE receievd note
public record NoteResponse(
    Guid Id,
    string Ciphertext,
    string Nonce,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc
);
