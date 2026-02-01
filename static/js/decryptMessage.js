import sodium from "https://esm.run/libsodium-wrappers"

async function decryptMessage(cipherMessage, sender, nonce){
    await sodium.ready;

    const response = await fetch(`/pubkey/${sender}`);
    const data = await response.json();
    const pubKey = sodium.from_base64(data.pubKey[0], sodium.base64_variants.ORIGINAL);

    const privKey = sodium.from_base64(sessionStorage.getItem('pk'), sodium.base64_variants.ORIGINAL);

    nonce = sodium.from_base64(nonce, sodium.base64_variants.URLSAFE);

    const plaintext = sodium.crypto_box_open_easy(
        sodium.from_base64(cipherMessage, sodium.base64_variants.URLSAFE),
        nonce,
        pubKey,
        privKey
    );

    return sodium.to_string(plaintext);
}

window.decryptMessage = decryptMessage;