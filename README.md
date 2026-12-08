# JotGuard

A web application allowing users to store secure text notes remotely, with the server never accessing them in plaintext. Notes are encrypted in the browser using Web Crypto API before upload, and decrypted only on the client after retrieval. Fluid design ensures accessibility on both desktop and mobile devices.

# Usage

- Register with a username and password combination.
- Login with your username and password.
- Write, edit, and delete notes.
- Notes are stored as ciphertext in your SQL database.
- The application is viewable in both desktop and mobile browsers.

# Local Build

## Prerequisites

- **.NET SDK** 10.0.X
- **NuGet Packages**
    - **Microsoft.Data.SqlClient** 8.0.0
- **SQL Server** 2016+
- **HTTPS Required**

## Setup

1. Clone the repository.
2. Create a SQL Server database and run `db/schema.sql` against it.
3. Save your SQL Server connection string in **user-secrets** from the repository root:

    `dotnet user-secrets set "ConnectionStrings:JotGuard" "Server=<YOUR SERVER>;Database=JotGuard;UserId=<YOUR DATABASE USER>;Password=<YOUR PASSWORD>;Encrypt=True;TrustServerCertificate=True;" --project src/JotGuard`

4. Trust the local dev certificate, if not already done:

    `dotnet dev-serts https --trust`

5. Run the HTTPS profile from the repository root:

    `dotnet run --project src/JotGuard --launch-profile https`

# Structure and Organization

```
┌── README.md
├── db
│   └── schema.sql                          # database schema and replication
├── docs
│   ├── auth_test.http                      # endpoint tests: auth and notes
│   ├── notes_test.http
│   └── resources.md                        # resources used during development
└── src
    └── JotGuard
        ├── Controllers
        │   ├── AuthController.cs           # controllers for auth and notes endpoints
        │   └── NotesController.cs
        ├── Data
        │   ├── DbConnectionFactory.cs      # facilitates database connections
        │   ├── NoteRepository.cs           # note and user storage schema
        │   └── UserRepository.cs
        ├── Models
        │   ├── AuthModels.cs               # data models for auth and notes
        │   ├── InputVerificaton.cs         # handles server-side data verification
        │   └── NoteModels.cs
        ├── Security
        │   ├── AuthKeyHasher.cs            # handles server-side auth key hashing
        │   └── UserClaims.cs               # builds and handles user cookie identity
        ├── Program.cs                      # application entry point
        └── wwwroot
            ├── app.js                      # frontend wiring and display logic
            ├── crypto.js                   # browser-side crypto helpers
            ├── index.html                  # main webpage
            └── style.css                   # styling
```

# API Endpoints

| Method | Endpoint | Description | Auth |
| :--- | :--- | :--- | :--- |
| POST | `/auth/register` | Creates a new user. | Public |
| GET | `/auth/salt` | Retrieve the salt associated with a username. | Public |
| POST | `/auth/login` | Start a new session as an authenticated user. | Public |
| POST | `/auth/logout` | Clear the authentication cookie. | Public |
| GET | `/notes` | List the user's notes. | Bearer |
| POST | `/notes` | Add a new note as a user. | Bearer |
| PUT | `/notes/{id}` | Update an existing note. | Bearer |
| DELETE | `/notes/{id}` | Delete an existing note. | Bearer |

# Database Schema

## dbo.Users
| Column | Type | Description | Constraints |
| :--- | :--- | :--- | :--- |
| UserId | `INT` | A unique user identifier. | NOT NULL, PRIMARY KEY |
| Username | `VARCHAR(64)` | The user's chosen string identifier. | NOT NULL, UNIQUE, LEN >= 3 |
| KdfSalt | `VARBINARY(16)` | The user's generated KdfSalt. | NOT NULL, LEN = 16 |
| AuthKeyHash | `VARBINARY(32)` | Key used for server-side authorization, stored as a hash. | NOT NULL, LEN = 32 |
| AuthKeySalt | `VARBINARY(16)` | Salt used for the user's AuthKey. | NOT NULL, LEN = 16 |
| CreatedAtUtc | `DATETIME2(0)` | UTC date/time of the user's registration. | NOT NULL |

## dbo.Notes
| Column | Type | Description | Constraints |
| :--- | :--- | :--- | :--- |
| NoteId | `UNIQUEIDENTIFIER` | A unique note identifier. | NOT NULL, PRIMARY KEY |
| UserId | `INT` | The user's chosen string identifier. | NOT NULL, FOREIGN KEY |
| Ciphertext | `VARBINARY(MAX)` | The note ciphertext. | NOT NULL |
| Nonce | `VARBINARY(12)` | Note's unique nonce. | NOT NULL, LEN = 12 |
| CreatedAtUtc | `DATETIME2(0)` | UTC date/time of the note's creation. | NOT NULL |
| UpdatedAtUtc | `DATETIME2(0)` | UTC date/time of the note's most recent update. | NOT NULL |

## Procedures

| Name | Description |
| :--- | :--- |
| `dbo.usp_CreateUser` | Create a new user in dbo.Users. |
| `dbo.usp_GetUserByUsername` | Return a user from dbo.Users, given Username. |
| `dbo.usp_AddNote` | Create a new note in dbo.Notes. |
| `dbo.usp_UpdateNote` | Update a note in dbo.Notes. |
| `dbo.usp_ListNotes` | List notes in dbo.Notes belonging to a specific UserId. |
| `dbo.usp_DeleteNote` | Deletes a note from dbo.Notes corresponding to a NoteId, belonging to a UserId. |
