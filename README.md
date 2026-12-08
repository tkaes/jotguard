# JotGuard
A web application allowing users to store secure text notes remotely, with the server never accessing them in plaintext. Notes are encrypted in the browser using Web Crypto API before upload, and decrypted only on the client after retrieval.

## Tooling
-	Backend: ASP.NET Core
-	Database: SQL Server
-	Frontend: HTML/CSS/JavaScript with Web Crypto API