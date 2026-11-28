using System.Data;

namespace JotGuard.Data;

public record NoteRecord(
    Guid NoteId,
    byte[] Ciphertext,
    byte[] Nonce,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc
);

public class NoteRepository
{
    private readonly DbConnectionFactory _db;

    public NoteRepository(DbConnectionFactory db)
    {
        _db = db;
    }


    // LIST NOTES by USERID
    // RETURNS: IReadOnlyList of NoteRecords
    public async Task<IReadOnlyList<NoteRecord>> ListAsync(int userId)
    {
        // await and store the SqlConnection
        await using var conn = await _db.OpenConnectionAsync();
        // await and store the ListNotes database procedure
        await using var cmd = conn.StoredProcedure("dbo.usp_ListNotes");

        // save the passed parameter to the db command parameters
        cmd.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;

        // create list
        var notes = new List<NoteRecord>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (!await reader.ReadAsync())
        {
            // add notes as they are read
            notes.Add(new NoteRecord(
                NoteId: reader.GetGuid(reader.GetOrdinal("NoteId")),                        // type: Guid
                Ciphertext: reader.GetFieldValue<byte[]>(reader.GetOrdinal("Ciphertext")),  // type: byte[]
                Nonce: reader.GetFieldValue<byte[]>(reader.GetOrdinal("Nonce")),            // type: byte[]
                CreatedAtUtc: reader.GetDateTime(reader.GetOrdinal("CreatedAtUtc")),        // type: DateTime
                UpdatedAtUtc: reader.GetDateTime(reader.GetOrdinal("UpdatedAtUtc"))         // type: DateTime
            ));
        }

        return notes;
    }


    // CREATE A NOTE
    // RETURNS: new note's NoteId
    public async Task<Guid> AddAsync
    (
        int userId,
        byte[] ciphertext,
        byte[] nonce
    )
    {
        // await and store the SqlConnection
        await using var conn = await _db.OpenConnectionAsync();
        // await and store the AddNote database procedure
        await using var cmd = conn.StoredProcedure("dbo.usp_AddNote");

        // save the passed parameters to the db command parameters
        cmd.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
        cmd.Parameters.Add("@Ciphertext", SqlDbType.VarBinary, -1).Value = ciphertext;  // size: -1 (MAX)
        cmd.Parameters.Add("@Nonce", SqlDbType.VarBinary, 12).Value = nonce;            // size: 12 bytes
        
        // execute the cmd async and wait for result (must be nullable)
        object? result = await cmd.ExecuteScalarAsync();
        return (Guid)result!; // ensure not null
    }


    // UPDATE A NOTE
    // RETURNS: false on fail (note does not exist or belongs to another user)
    public async Task<bool> UpdateAsync
    (
        int userId,
        Guid noteId,
        byte[] ciphertext,
        byte[] nonce
    )
    {
        // await and store the SqlConnection
        await using var conn = await _db.OpenConnectionAsync();
        // await and store the UpdateNote database procedure
        await using var cmd = conn.StoredProcedure("dbo.usp_UpdateNote");

        cmd.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
        cmd.Parameters.Add("@NoteId", SqlDbType.UniqueIdentifier).Value = noteId;
        cmd.Parameters.Add("@Ciphertext", SqlDbType.VarBinary, -1).Value = ciphertext;  // size: -1 (MAX)
        cmd.Parameters.Add("@Nonce", SqlDbType.VarBinary, 12).Value = nonce;            // size: 12 bytes
        
        // execute the cmd async and wait for result (must be nullable)
        object? result = await cmd.ExecuteScalarAsync();
        // sql procedure returns 1 if updated, 0 if not
        return Convert.ToInt32(result) > 0;
    }


    // DELETE A NOTE
    // RETURNS: false on fail (note does not exist or belongs to another user)
    public async Task<bool> DeleteAsync(int userId, Guid noteId)
    {
        // await and store the SqlConnection
        await using var conn = await _db.OpenConnectionAsync();
        // await and store the DeleteNote database procedure
        await using var cmd = conn.StoredProcedure("dbo.usp_DeleteNote");

        cmd.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
        cmd.Parameters.Add("@NoteId", SqlDbType.UniqueIdentifier).Value = noteId;

        // execute the cmd async and wait for result (must be nullable)
        object? result = await cmd.ExecuteScalarAsync();
        // sql procedure returns 1 if deleted, 0 if not
        return Convert.ToInt32(result) > 0;
    }
    
}
