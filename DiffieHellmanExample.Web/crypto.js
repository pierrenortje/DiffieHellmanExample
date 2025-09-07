async function generateKey() {
    return crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        true, // extractable public for SPKI
        ["deriveBits"]
    );
};
async function exportSpki(key) {
    const spki = await crypto.subtle.exportKey("spki", key);

    return arrayBufferToBase64(spki);
};
async function importKey(spkiB64) {
    const spki = base64ToArrayBuffer(spkiB64);
    return crypto.subtle.importKey(
        "spki",
        spki,
        { name: "ECDH", namedCurve: "P-256" },
        false,
        [] // public key, no usages
    );
};
async function generateDeriveKey(
    myPrivKey,
    theirPubKey,
    saltB64,
    infoUtf8
) {
    // Step 1: Derive raw ECDH shared bits (P-256 -> 256 bits)
    const sharedBits = await crypto.subtle.deriveBits(
        { name: "ECDH", public: theirPubKey },
        myPrivKey,
        256
    );

    // Step 2: Import raw shared bits as HKDF "IKM"
    const ikmKey = await crypto.subtle.importKey(
        "raw",
        sharedBits,
        { name: "HKDF" },
        false,
        ["deriveKey", "deriveBits"]
    );

    // Step 3: Derive AES-GCM-256 key via HKDF(SHA-256)
    const enc = new TextEncoder();
    const derivedKey = await crypto.subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt: base64ToArrayBuffer(saltB64),
            info: enc.encode(infoUtf8),
        },
        ikmKey,
        { name: "AES-GCM", length: 256 },
        false, // extractable = false because we do not want the private key to be extractable
        ["encrypt", "decrypt"]
    );

    return derivedKey;
};

// Encrypt request / Decrypt response
async function encryptRequest(key, data) {
    const plaintextUtf8 = JSON.stringify(data);

    const enc = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        enc.encode(plaintextUtf8)
    );

    // Web Crypto returns ciphertext || tag concatenated
    return {
        iv: arrayBufferToBase64(iv.buffer),
        ciphertext: arrayBufferToBase64(ct),
    };
};

async function decryptResponse(key, resp) {
    const ctEnc = base64ToArrayBuffer(resp.data.ciphertext);
    const tagEnc = base64ToArrayBuffer(resp.data.tag);

    // Concatenate the ciphertext and tag
    var cat = new Uint8Array(ctEnc.byteLength + tagEnc.byteLength);
    cat.set(new Uint8Array(ctEnc), 0);
    cat.set(new Uint8Array(tagEnc), ctEnc.byteLength);

    const iv = base64ToArrayBuffer(resp.data.iv);
    const ciphertext = cat.buffer;

    const decrypted = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: new Uint8Array(iv),
        },
        key,
        ciphertext
    );

    const decoder = new TextDecoder();
    var jsonBody = decoder.decode(decrypted);
    return JSON.parse(jsonBody);
};
