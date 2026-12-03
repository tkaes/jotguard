using System.Buffers.Text;

namespace JotGuard.Models;

// SERVER-SIDE VALIDATION FOR EVERYTHING SENT BY THE BROWSER
public static class InputVerification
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
    public static bool NormalizeUsername(string? raw, out string normalized)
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


    // PARSE AND VALIDATE KDF SALT: check size and decode
    // RETURNS: false on failure
    public static bool ParseKdfSalt 
    (
        string? base64,
        out byte[] kdfSalt
    )
    {
        kdfSalt = [];

        // ensure base64 salt string exists
        if (base64 is null)
        {
            return false;
        }

        // length check
        if (base64.Length != Base64.GetMaxEncodedToUtf8Length(KdfSaltSize))
        {
            return false;
        }

        try
        {
            byte[] decodedKdfSalt = Convert.FromBase64String(base64);

            if (decodedKdfSalt.Length != KdfSaltSize)
            {
                return false;
            }

            kdfSalt = decodedKdfSalt;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
    

    // PARSE AND VALIDATE NOTES: separate fields, check sizes where possible
    // RETURNS: false on failure
    public static bool ParseNote
    (
        NoteRequest? request,
        out byte[] ciphertext,
        out byte[] nonce
    )
    {
        ciphertext = [];
        nonce = [];

        // check request exists
        if (request?.Nonce is null || request.Ciphertext is null)
        {
            return false;
        }

        // length check
        if (request.Nonce.Length > Base64.GetMaxEncodedToUtf8Length(NonceSize) ||
            request.Ciphertext.Length > Base64.GetMaxEncodedToUtf8Length(MaxCiphertextBytes))
        {
            return false;
        }

        try
        {
            byte[] decodedNonce = Convert.FromBase64String(request.Nonce);
            byte[] decodedCiphertext = Convert.FromBase64String(request.Ciphertext);

            if (decodedNonce.Length != NonceSize || decodedCiphertext.Length > MaxCiphertextBytes)
            {
                return false;
            }

            nonce = decodedNonce;
            ciphertext = decodedCiphertext;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

}
