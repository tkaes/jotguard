namespace JotGuard.Security;

public record StoredAuthKey(
    byte[] Hash,
    byte[] Salt
);

public class AuthKeyHasher
{
    
}