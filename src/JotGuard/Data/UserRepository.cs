using System.Data;
using Microsoft.Data.SqlClient;
using JotGuard.Security;

namespace JotGuard.Data;

public record UserRecord(
    int UserId,
    string Username,
    byte[] KdfSalt,
    StoredAuthKey AuthKey
);

public class UserRepository
{
    private readonly DbConnectionFactory _db;

    public UserRepository(DbConnectionFactory db)
    {
        _db = db;
    }


    // CREATE A USER
    // RETURNS: new UserId, null if username taken
    public async Task<int?> CreateAsync(
        string username,
        byte[] kdfSalt,
        StoredAuthKey authKey
    )
    {
        // await and store the SqlConnection
        await using var conn = await _db.OpenConnectionAsync();
        // await and store the CreateUser database procedure
        await using var cmd = conn.StoredProcedure("dbo.usp_CreateUser");

        // save the passed parameters to the db command parameters
        cmd.Parameters.Add("@Username", SqlDbType.VarChar, 64).Value = username;
        cmd.Parameters.Add("@KdfSalt", SqlDbType.VarBinary, 16).Value = kdfSalt;
        cmd.Parameters.Add("@AuthKeyHash", SqlDbType.VarBinary, 32).Value = authKey.Hash;
        cmd.Parameters.Add("@AuthKeySalt", SqlDbType.VarBinary, 16).Value = authKey.Salt;

        // Source - https://stackoverflow.com/a/24740451
        try
        {
            // execute the cmd async and wait for result (must be nullable)
            object? result = await cmd.ExecuteScalarAsync();
            // ExecuteScalarAsync returns the first column of the
            // first row in the first returned result set (aka UserId)
            // make sure the UserId is an integer
            return Convert.ToInt32(result);
        }
        catch(SqlException ex)
        {
            // catch SqlExceptions UniqueConstraintViolation (2627) and UniqueIndexViolation (2601)
            if(ex.Number == 2627 || ex.Number == 2601 )
            {
                return null;
            }

            throw;
        }
    }


    // GET USER BY USERNAME
    // RETURNS: the user as a UserRecord, or null if user does not exist
    public async Task<UserRecord?> GetUserByUsernameAsync
    (
        string username
    )
    {
        // await and store the SqlConnection
        await using var conn = await _db.OpenConnectionAsync();
        // await and store the GetUserByUsername database procedure
        await using var cmd = conn.StoredProcedure("dbo.usp_GetUserByUsername");

        // save the passed parameter to the db command parameter
        cmd.Parameters.Add("@Username", SqlDbType.VarChar, 64).Value = username;

        await using var reader = await cmd.ExecuteReaderAsync();
        if (!await reader.ReadAsync())
        {
            return null;
        }

        var storedKey = new StoredAuthKey(
            Hash: reader.GetFieldValue<byte[]>(reader.GetOrdinal("AuthKeyHash")),   // type: byte[]
            Salt: reader.GetFieldValue<byte[]>(reader.GetOrdinal("AuthKeySalt"))    // type: byte[]
        );

        return new UserRecord(
            UserId: reader.GetInt32(reader.GetOrdinal("UserId")),                   // type: int32
            Username: reader.GetString(reader.GetOrdinal("Username")),              // type: string
            KdfSalt: reader.GetFieldValue<byte[]>(reader.GetOrdinal("KdfSalt")),    // type: byte[]
            AuthKey: storedKey                                                      // type: StoredAUthKey
        );
    }

}
