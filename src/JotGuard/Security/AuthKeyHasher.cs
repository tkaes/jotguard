using System.Security.Cryptography;

namespace JotGuard.Security;

public record StoredAuthKey(
    byte[] Hash,
    byte[] Salt
);

// SERVER-SIDE PBKDF2-SHA256 HASHING of AUTH KEY derived by browser from user password
public static class AuthKeyHasher
{
    public const int Iterations = 600000;
    public const int SaltSize = 16;
    public const int HashSize = 32;
    public const int AuthKeySize = 32;


    // PARSE AN AUTH KEY: convert from base64
    public static bool ParseAuthKey(string? base64, out byte[] authKey)
    {
        authKey = [];

        // length check: 32-byte auth key should be 44 base64 characters
        if (base64 is not { Length: 44 })
        {
            return false;
        }

        try
        {
            byte[] decodedAuthKey = Convert.FromBase64String(base64);

            if (decodedAuthKey.Length != AuthKeySize)
            {
                return false;
            }

            authKey = decodedAuthKey;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }


    // HASH AN AUTH KEY: convert to base64
    public static StoredAuthKey Hash(byte[] authKey)
    {
        // throw argument null exception if no authKey given
        // or if authKey length is not acceptable
        ArgumentNullException.ThrowIfNull(authKey);
        if (authKey.Length != AuthKeySize)
        {
            throw new ArgumentException($"Auth key must be {AuthKeySize} bytes.", nameof(authKey));
        }

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            authKey, salt, Iterations, HashAlgorithmName.SHA256, HashSize
        );

        return new StoredAuthKey(
            hash, salt
        );
    }


    // CHECK AN AUTH KEY: verify against a stored hash
    public static bool Verify(byte[] authKey, StoredAuthKey stored)
    {
        // throw argument null exception if no authKey/stored authKey given
        ArgumentNullException.ThrowIfNull(authKey);
        ArgumentNullException.ThrowIfNull(stored);

        // length check
        if (stored.Hash is not { Length: > 0 } ||
            stored.Salt is not { Length: > 0 })
        {
            return false;
        }

        // re-derive the hash
        byte[] computed = Rfc2898DeriveBytes.Pbkdf2(
            authKey, stored.Salt, Iterations, HashAlgorithmName.SHA256, stored.Hash.Length
        );
        // check that computed hash is the same as stored hash
        return CryptographicOperations.FixedTimeEquals(computed, stored.Hash);
    }

}
