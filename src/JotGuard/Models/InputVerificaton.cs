namespace JotGuard.Models;

// SERVER-SIDE VALIDATION FOR EVERYTHING SENT BY THE BROWSER
public class InputVerification
{
    // USERNAME LENGTH CONSTS
    public const int UsernameMinLength = 3;
    public const int UsernameMaxLength = 64;

    // KDF CONSTS
    public const int KdfSaltSize = 16;
    public const int KdfIterations = 600000;

    // CIPHERTEXT CONSTS
    public const int NonceSize = 12;
    // 16 KB: 1), TLS record optimization, 2) avoid the .NET LOH, 3) memory/DoS protection
    public const int MaxCiphertextBytes = 16384;


    // NORMALIZE A USERNAME: trim, validate, lowercase (case-insensitive)
    // RETURNS: true if normalized, false on fail
    public bool NormalizeUsername(string? raw, out string normalized)
    {
        normalized = string.Empty;

        // try to remove whitespace, on failure return empty string
        string trimmed = raw?.Trim() ?? string.Empty;
        // ensure trimmed length fits requirements
        if (trimmed.Length < UsernameMinLength || trimmed.Length > UsernameMaxLength)
        {
            return false;
        }

        foreach (char c in trimmed)
        {
            // ensure all characters are alphanumeric, underscore, dash, or period
            if (!(char.IsAsciiLetter(c) || char.IsAsciiDigit(c) || c is '_' or '-' or '.'))
            {
                return false;
            }
        }
        
        // force lowercase
        normalized = trimmed.ToLower();
        return true;
    }
    
}
