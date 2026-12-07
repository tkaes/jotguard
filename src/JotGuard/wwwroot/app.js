import {
    KDF_ITERATIONS, generateKdfSalt, deriveKeys, encryptNote, decryptNote
} from "./crypto.js";

const MIN_PASS_LENGTH = 10;

/* ---------- STORE ENCKEY IN MEMORY ---------- */
let encKey = null;

// Source - https://stackoverflow.com/a/6398800
// shorthand to select an element by id
var $ = function( id ) { return document.getElementById( id ); };


/* ---------- VIEWS ---------- */
// show a specific view
function showView(viewId) {
    // remove active class from other sections
    document.querySelectorAll(".view").forEach((section) => section.classList.remove("active"));
    // only the requested section has active class
    $(viewId).classList.add("active");
}

// hide login/register links, show logout button
function setSignedIn(signedIn) {
    $("nav-login").hidden = signedIn;
    $("nav-register").hidden = signedIn;
    $("logout-btn").hidden = !signedIn;
}

// show an error in the error box
function showError(box, message) {
    // NO innerHTML, just textContent
    box.textContent = message;
}

// clear all error box content
function clearErrors() {
    document.querySelectorAll(".error-message").forEach((box) => {
        box.textContent = "";
    });
}

// clear password field content
function clearPasswordFields(form) {
    form.querySelectorAll("input[type='password']").forEach((input) => {
        input.value = "";
    });
}


/* ---------- API HANDLER ---------- */
async function api(method, path, body) {
    const options = { method, headers: {}, credentials: "same-origin" };
    // treat content type as JSON
    if (body !== undefined) {
        options.headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(body);
    }

    const response = await fetch(path, options);

    let data = null;
    // if not 204 (no content)
    if (response.status !== 204) {
        try {
            // await resposne
            data = await response.json()
        } catch {
            // if error, data is null
            data = null;
        }
    }

    if (!response.ok) {
        const error = new Error(data?.error ?? `Request failed (${response.status})`);
        error.status = response.status;
        throw error;
    }
    
    return data;
}


/* ---------- SESSION ---------- */
function startSession(username, key) {
    encKey = key;   // --------------- SAVE THE KEY FIRST
    // show user-specific content
    $("notes-user").textContent = `Welcome, ${username}.`;
    // show signed in views
    setSignedIn(true);
    showView("notes");
    loadNotes();
}

function endSession(message) {
    encKey = null;  // --------------- ERASE THE KEY FIRST
    // remove all user-specific content
    $("notes-list").replaceChildren();
    $("notes-empty").hidden = true;
    $("notes-user").textContent = "";
    $("new-note").value = "";
    // show non-signed in views
    setSignedIn(false);
    clearErrors();
    showView("login");
    // show message if exists
    if (message) {
        showError($("login-error"), message);
    }
}

async function logout() {
    try{
        await api("POST", "/api/auth/logout");
    } catch {
        // even if the request fails, discard the key
    }
    endSession();
}


/* ---------- REGISTER AND LOGIN ---------- */
async function handleRegister(form) {
    clearErrors();
    // save register-specific elements
    const errorBox = $("register-error");
    const username = $("register-username").value.trim();
    const password = $("register-password").value;
    const confirm = $("register-confirm").value;

    // length check
    if (password.length < MIN_PASS_LENGTH) {
        showError(errorBox, `Password must be at least ${MIN_PASS_LENGTH} characters.`);
        return;
    }
    // password must match confirmation
    if (password !== confirm) {
        showError(errorBox, "Passwords do not match.");
        return;
    }

    try {
        // generate salt and derive keys
        const kdfSalt = generateKdfSalt();
        const { encKey: key, authKey } = await deriveKeys(password, kdfSalt, KDF_ITERATIONS);
        // sent the register request
        const result = await api("POST", "/api/auth/register", {
            username, authKey, kdfSalt
        });

        form.reset();
        // log in new user
        startSession(result.username, key);
    } catch (error) {
        showError(errorBox, error.message);
    } finally {
        clearPasswordFields(form);
    }
}

async function handleLogin(form) {
    clearErrors();
    // save login-specific elements
    const errorBox = $("login-error");
    const username = $("login-username").value.trim();
    const password = $("login-password").value;

    try {
        // browser needs user's salt to derive keys
        const { kdfSalt } = await api(
            "GET", `/api/auth/salt?username=${encodeURIComponent(username)}`
        );
        // derive keys from received salt
        const { encKey: key, authKey } = await deriveKeys(password, kdfSalt, KDF_ITERATIONS);
        // login with derived key
        const result = await api(
            "POST", "/api/auth/login", { username, authKey }
        );

        form.reset();
        startSession(result.username, key);
    } catch (error) {
        // user was rejected for some reason
        const rejected = error.status === 400 || error.status === 401;
        // show invalid credentials if rejected, generic message if something else
        showError(errorBox, rejected ? "Invalid credentials." : "Something went wrong. Try again.");
    } finally {
        clearPasswordFields(form);
    }
}


/* ---------- NOTES ---------- */
function updateEmptyMessage() {
    // show or hide the "no notes" message
    $("notes-empty").hidden = $("notes-list").children.length > 0;
}

function handleNotesError(error) {
    // if unauthorized
    if (error.status === 401) {
        endSession("Your session expired. Please log in again.");
        return;
    }
    // show error message, or generic message
    showError($("notes-error"), error.status || !(error instanceof TypeError) ? error.message : "Something went wrong. Try again.");
}

// create a button with custom label and onClick method
function makeButton(label, onClick) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = label;                 // custom label
    button.addEventListener("click", onClick);  // custom onClick method
    return button;
}

function deleteButton(id, item) {
    return makeButton("Delete", async () => {
        // prompt for deletion confirmation
        if (!window.confirm("Delete this note?")) {
            return;
        }
        $("notes-error").textContent = "";
        try {
            // try delete note
            await api(
                "DELETE", `/api/notes/${id}`
            );
            item.remove();
            updateEmptyMessage();
        } catch (error) {
            handleNotesError(error);
        }
    });
}

function placeNote(item, prepend) {
    const list = $("notes-list");
    // place notes in order
    if (prepend) {
        list.prepend(item);
    } else {
        list.append(item);
    }
    updateEmptyMessage();
}

function renderNote(id, text, prepend = false) {
    // the whole note is a list
    const item = document.createElement("li");
    item.className = "note";

    // create the text area
    const area = document.createElement("textarea");
    area.rows = 4;
    area.value = text;
    area.setAttribute("aria-label", "Note Text");

    // create the status area
    const status = document.createElement("span");
    status.className = "note-status";
    area.addEventListener("input", () => { status.textContent = ""; });

    // create the save button
    const save = makeButton("Save", async () => {
        $("notes-error").textContent = "";
        try {
            // new nonce generated via encryptNote on every save
            await api("PUT", `/api/notes/${id}`, await encryptNote(encKey, area.value));
            status.textContent = "Saved";
        } catch (error) {
            handleNotesError(error);
        }
    });

    // create the note actions area (save/delete)
    const actions = document.createElement("div");
    actions.className = "note-actions";
    actions.append(save, deleteButton(id, item), status);

    // build the note
    item.append(area, actions);
    placeNote(item, prepend);
}

// allows a note that failed to decrypt to be deleted but not edited
function renderUndecryptable(id) {
    // the whole note is a list
    const item = document.createElement("li");
    item.className = "note";

    // special note message
    const message = document.createElement("p");
    message.textContent = "This note could not be decrypted.";

    // actions are delete only
    const actions = document.createElement("div");
    actions.className = "note-actions";
    actions.append(deleteButton(id, item));

    // build the note
    item.append(message, actions);
    placeNote(item, false);
}

async function loadNotes() {
    // clear the notes list and error box
    $("notes-list").replaceChildren();
    $("notes-error").textContent = "";

    try {
        // try get users' notes
        const notes = await api("GET", "/api/notes");
        for (const note of notes) {
            if (!encKey) {
                return; // ---------- logged out while loading
            }
            try {
                // decrypt and render a single note
                renderNote(note.id, await decryptNote(encKey, note));
            } catch {
                // if error, allow note deletion
                renderUndecryptable(note.id);
            }
        }
        updateEmptyMessage();
    } catch (error) {
        handleNotesError(error);
    }
}

async function handleAddNote() {
    // clear error message
    $("notes-error").textContent = "";
    // get the new note plaintext
    const text = $("new-note").value;
    if (!text.trim()) {
        return;
    }

    try {
        // encrypt the note
        const payload = await encryptNote(encKey, text);
        // send payload
        const { id } = await api("POST", "/api/notes", payload);
        renderNote(id, text, true); // newest first
        $("new-note").value = "";   // clear the new note area
    } catch (error) {
        handleNotesError(error);
    }
}


/* ---------- WIRING ---------- */
function onSubmit(form, handler) {
    form.addEventListener("submit", async (event) => {
        // prevent default action, handle with custom logic
        event.preventDefault();
        // find the submit button and label
        const button = form.querySelector("button[type='submit']");
        const label = button.textContent;
        // disable button while trying to handle
        button.disabled = true;
        button.textContent = "Working…";
        try {
            // try to handle
            await handler(form);
        } finally {
            // after finishing, un-disable button
            button.disabled = false;
            button.textContent = label;
        }
    }); 
}

/* ---------- REGISTER HANDLERS FOR EACH FORM TYPE ---------- */
onSubmit($("login-form"), handleLogin);
onSubmit($("register-form"), handleRegister);
onSubmit($("add-note-form"), handleAddNote);

/* ---------- HANDLE DATA-VIEW LOGIC INDIVIDUALLY ---------- */
document.querySelectorAll("[data-view]").forEach((link) => {
    link.addEventListener("click", (event) => {
        event.preventDefault();
        clearErrors();
        showView(link.dataset.view);
    });
});

/* ---------- REGISTER LOGOUT BUTTON HANDLER ---------- */
$("logout-btn").addEventListener("click", logout);

/* ---------- ON LOAD: NO ONE LOGGED IN, LOGIN VIEW SHOWN ---------- */
setSignedIn(false);
showView("login");
