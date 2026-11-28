SET NOCOUNT ON;     -- mute messages
GO

-- drop old objects
DROP PROCEDURE IF EXISTS dbo.usp_CreateUser;
DROP PROCEDURE IF EXISTS dbo.usp_GetUserByUsername;
DROP PROCEDURE IF EXISTS dbo.usp_AddNote;
DROP PROCEDURE IF EXISTS dbo.usp_UpdateNote;
DROP PROCEDURE IF EXISTS dbo.usp_ListNotes;
DROP PROCEDURE IF EXISTS dbo.usp_GetNote;
DROP PROCEDURE IF EXISTS dbo.usp_DeleteNote;
GO

DROP TABLE IF EXISTS dbo.Notes;
DROP TABLE IF EXISTS dbo.Users;
GO

-- USER TABLE
CREATE TABLE dbo.Users (
    UserId INT PRIMARY KEY,
    Username VARCHAR(64) NOT NULL,
    KdfSalt VARBINARY(16) NOT NULL,         -- 16-bit rule
    AuthKeyHash VARBINARY(32) NOT NULL,     -- SHA-256 is 32 bytes
    AuthKeySalt VARBINARY(16) NOT NULL,     -- 16-bit rule
    CreatedAtUtc DATETIME2(0) NOT NULL      -- DATETIME2 recommended
);
GO

-- NOTES TABLE
CREATE TABLE dbo.Notes (
    NoteId UNIQUEIDENTIFIER PRIMARY KEY DEFAULT NEWSEQUENTIALID(),
    UserId INT NOT NULL,
    Ciphertext VARBINARY(MAX) NOT NULL,     -- store ciphertext in binary
    Nonce VARBINARY(12) NOT NULL,           -- 12-byte (AES-GCM)
    CreatedAtUtc DATETIME2(0) NOT NULL,     -- DATETIME2 recommended
    UpdatedAtUtc DATETIME2(0) NOT NULL
);
GO

-- PROCEDURES

-- CREATE USER
-- RETURNS: new UserId
CREATE PROCEDURE dbo.usp_CreateUser
    @Username VARCHAR(64),
    @KdfSalt VARBINARY(16),
    @AuthKeyHash VARBINARY(32),
    @AuthKeySalt VARBINARY(16)
AS
BEGIN
    SET NOCOUNT ON;     -- mute messages

    INSERT INTO dbo.Users
        (Username, KdfSalt, AuthKeyHash, AuthKeySalt)
    OUTPUT INSERTED.UserId
    VALUES
        (@Username, @KdfSalt, @AuthKeyHash, @AuthKeySalt);
END;
GO

-- GET USER BY USERNAME
CREATE PROCEDURE dbo.usp_GetUserByUsername
    @Username VARCHAR(64)
AS
BEGIN
    SET NOCOUNT ON;     -- mute messages

    SELECT UserId, Username, KdfSalt, AuthKeyHash, AuthKeySalt
    FROM dbo.Users
    WHERE Username = @Username;
END;
GO

-- CREATE NOTE
-- RETURNS: new NoteId
CREATE PROCEDURE dbo.usp_AddNote
    @UserId INT,
    @Ciphertext VARBINARY(MAX),
    @Nonce VARBINARY(12)
AS
BEGIN
    SET NOCOUNT ON;     -- mute messages

    INSERT INTO dbo.Notes (UserId, Ciphertext, Nonce)
    OUTPUT INSERTED.NoteId
    VALUES (@UserId, @Ciphertext, @Nonce)
END;
GO

-- UPDATE NOTE
-- RETURNS: RowsAffected (this will give 1 if note was updated, else 0)
CREATE PROCEDURE dbo.usp_UpdateNote
    @NoteId INT,
    @UserId INT,
    @Ciphertext VARBINARY(MAX),
    @Nonce VARBINARY(12)
AS
BEGIN
    SET NOCOUNT ON;     -- mute messages

    UPDATE dbo.NOTES
    SET Ciphertext = @Ciphertext,
        Nonce = @Nonce,
        UpdatedAtUtc = SYSUTCDATETIME()
    WHERE NoteId = @NoteId
    AND UserId = @UserId;

    SELECT @@ROWCOUNT AS RowsAffected;
END;
GO

-- LIST EVERY NOTE OWNED BY A USER
CREATE PROCEDURE dbo.usp_ListNotes
    @UserId INT
AS
BEGIN
    SET NOCOUNT ON;     -- mute messages

    SELECT NoteId, Ciphertext, Nonce, CreatedAtUtc, UpdatedAtUtc
    FROM dbo.Notes
    WHERE UserId = @UserId
    ORDER BY UpdatedAtUtc DESC;     -- order by recently updated, descending
END;
GO

-- DELETE A NOTE
-- RETURNS: RowsAffected (this will give 1 if the note was deleted, else 0)
CREATE PROCEDURE dbo.usp_DeleteNote
    @UserId INT,
    @NoteId INT
AS
BEGIN
    SET NOCOUNT ON;     -- mute messages

    DELETE FROM dbo.Notes
    WHERE NoteId = @NoteId
    AND UserId = @UserId;

    SELECT @@ROWCOUNT As RowsAffected;
END;
GO
