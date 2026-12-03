using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

using JotGuard.Data;
using JotGuard.Security;
using JotGuard.Models;

namespace JotGuard.Controllers;

// NOTES ENDPOINTS
[ApiController]
[Authorize]
[Route("api/notes")]
public class NotesController : Controller
{
    private const int MaxRequestBytes = 31 * 1024;  // 32 KB: memory/DoS protection

    private readonly NoteRepository _notes;

    public NotesController(NoteRepository notes)
    {
        _notes = notes;
    }


    // LIST THE SIGNED-IN USER'S ENCRYPTED NOTES
    [HttpGet]
    public async Task<IActionResult> List()
    {
        // try to get user claim
        if (!UserClaims.GetUserId(User, out int userId))
        {
            // on fail: unauthorized user
            return Unauthorized();
        }

        // prevent caching of user notes
        Response.Headers.CacheControl = "no-store";

        IReadOnlyList<NoteRecord> records = await _notes.ListAsync(userId);
        return Ok(records.Select(ToResponse));
    }


    // STORE A NEW ENCRYPTED NOTE
    // RETURNS: new note's id
    [HttpPost]
    [RequestSizeLimit(MaxRequestBytes)]
    public async Task<IActionResult> Add([FromBody] NoteRequest request)
    {
        // try to get user claim
        if (!UserClaims.GetUserId(User, out int userId))
        {
            // on fail: unauthorized user
            return Unauthorized();
        }

        // get the note's ciphertext and nonce
        if (!InputVerification.ParseNote(request, out byte[] ciphertext, out byte[] nonce))
        {
            return Error(StatusCodes.Status400BadRequest, "Malformed request.");
        }

        // add new note, get its id
        Guid id = await _notes.AddAsync(userId, ciphertext, nonce);
        return StatusCode(StatusCodes.Status201Created, new { id });
    }


    // REPLACE A NOTE'S CIPHERTEXT
    [HttpPut("{id:guid}")]
    [RequestSizeLimit(MaxRequestBytes)]
    public async Task<IActionResult> Update(Guid id, [FromBody] NoteRequest request)
    {
        // try to get user claim
        if (!UserClaims.GetUserId(User, out int userId))
        {
            // on fail: unauthorized user
            return Unauthorized();
        }

        // get the note's ciphertext and nonce
        if (!InputVerification.ParseNote(request, out byte[] ciphertext, out byte[] nonce))
        {
            return Error(StatusCodes.Status400BadRequest, "Malformed request.");
        }

        // save update status
        bool updated = await _notes.UpdateAsync(userId, id, ciphertext, nonce);
        return updated
            ? NoContent()
            : Error(StatusCodes.Status404NotFound, "Note not found.");
    }


    // DELETE A NOTE
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id)
    {
        // try to get user claim
        if (!UserClaims.GetUserId(User, out int userId))
        {
            // on fail: unauthorized user
            return Unauthorized();
        }

        // save deletion status
        bool deleted = await _notes.DeleteAsync(userId, id);
        return deleted
            ? NoContent()
            : Error(StatusCodes.Status404NotFound, "Note not found.");
    }


    // CONVERT A NOTERECORD TO A NOTERESPONSE
    // RETURNS: NoteResponse version of a single note
    private static NoteResponse ToResponse(NoteRecord note)
    {
        return new NoteResponse(
            Id: note.NoteId,
            Ciphertext: Convert.ToBase64String(note.Ciphertext),
            Nonce: Convert.ToBase64String(note.Nonce),
            CreatedAtUtc: note.CreatedAtUtc,
            UpdatedAtUtc: note.UpdatedAtUtc
        );
    }

    // CREATE A STATUS CODE WITH STATUS AND MESSAGE
    private ObjectResult Error(int status, string message)
    {
        return StatusCode(status, new { error = message });
    }
}
