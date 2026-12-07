export const KDF_ITERATIONS = 600000;
export const MAX_NOTE_BYTES = 16384;
const SALT_BYTES = 16;
const NONCE_BYTES = 12;

// wipe sensitive data (zero out)
const wipe = (data) => (data instanceof ArrayBuffer ? new Uint8Array(data) : data).fill(0);


/* --------------- BASE 64 HELPERS --------------- */
const enc = new TextEncoder();
const dec = new TextDecoder();

const toB64 = (bytes) => new Uint8Array(bytes).toBase64();
const fromB64 = (string) => Uint8Array.fromBase64(string);


/* --------------- KEY DERIVATION --------------- */
export function generateKdfSalt() {
    return toB64(crypto.getRandomValues(new Uint8Array(SALT_BYTES)));
}

export async function deriveKeys(password, kdfSalt, iterations = KDF_ITERATIONS) {
    const salt = fromB64(kdfSalt);
    if (salt.length !== SALT_BYTES) {
        throw new Error("Unexpected salt length.");
    }

    /* -------- IMPORT THE PASSWORD -------- */
    const passwordBytes = enc.encode(password);
    const passwordKey = await crypto.subtle.importKey(
        "raw", passwordBytes, "PBKDF2", false, ["deriveBits"]
    );
    wipe(passwordBytes);

    /* -------- DERIVE MASTER KEY -------- */
    const masterSecret = await crypto.subtle.deriveBits(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" }, passwordKey, 256
    );

    try {
        const hkdfKey = await crypto.subtle.importKey(
            "raw", masterSecret, "HKDF", false, ["deriveKey", "deriveBits"]
        );
        const params = (label) => ({
            name: "HKDF", hash: "SHA-256",
            salt: enc.encode("jotguard"), info: enc.encode(label)
        });

        /* -------- DERIVE ENCRYPTION KEY -------- */
        const encKey = await crypto.subtle.deriveKey(
            params("enc"), hkdfKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
        );

        /* -------- DERIVE AUTHORIZATION KEY -------- */
        const authBits = await crypto.subtle.deriveBits(
            params("auth"), hkdfKey, 256
        );
        const authKey = toB64(authBits);
        wipe(authBits);

        return{ encKey, authKey };
    } finally {
        wipe(masterSecret);
    }
}


/* --------------- NOTE ENCRYPTION/DECRYPTION --------------- */
export async function encryptNote(encKey, text) {
    const plaintext = enc.encode(text);
    if (plaintext.length > MAX_NOTE_BYTES) {
        throw new Error("Note is too long.");
    }

    // create a random nonce for every encryption
    const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce}, encKey, plaintext
    );

    return { ciphertext: toB64(ciphertext), nonce: toB64(nonce) }
}

export async function decryptNote(encKey, note) {
    try {
        const plaintext = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: fromB64(note.nonce) }, encKey, fromB64(note.ciphertext)
        );
        return dec.decode(plaintext);
    } catch {
        throw new Error("Note could not be decrypted.");
    }
}
