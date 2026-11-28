using System.Data;
using Microsoft.Data.SqlClient;

namespace JotGuard.Data;

public class DbConnectionFactory
{
    private readonly string _connectionString;

    public DbConnectionFactory(IConfiguration configuration)
    {
        // connection string, part of the project configuration
        _connectionString = configuration.GetConnectionString("JotGuard")
            ?? throw new InvalidOperationException("Connection String 'JotGuard' is not configured.");
    }

    public async Task<SqlConnection> OpenConnectionAsync()
    {
        // open connections async via pooling
        var conn = new SqlConnection(_connectionString);
        try
        {
            await conn.OpenAsync();
            return conn;
        }
        catch
        {
            await conn.DisposeAsync();
            throw;
        }
    }
}

internal static class SqlConnectionExtensions
{
    // Source - https://stackoverflow.com/a/1260961
    // creates a command that calls a database procedure by name
    public static SqlCommand StoredProcedure(this SqlConnection conn, string name) =>
        new(name, conn) { CommandType = CommandType.StoredProcedure };
}
