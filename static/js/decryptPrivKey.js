import sodium from "https://esm.run/libsodium-wrappers"

async function decryptPrivKey(encryptedPrivKey, encryptKey, nonce){
    await sodium.ready;

    const privKey = sodium.crypto_secretbox_open_easy(
        sodium.from_base64(encryptedPrivKey, sodium.base64_variants.ORIGINAL),
        sodium.from_base64(nonce, sodium.base64_variants.ORIGINAL),
        encryptKey
    );
    return sodium.to_base64(privKey,sodium.base64_variants.ORIGINAL);
}

window.decryptPrivKey = decryptPrivKey;