import sodium from "https://esm.run/libsodium-wrappers"

async function encryptMessage(plainMessage, reciever, nonce){
    await sodium.ready;

    const response = await fetch(`/pubkey/${reciever}`);
    const data = await response.json();
    const pubKey = sodium.from_base64(data.pubKey[0], sodium.base64_variants.ORIGINAL);

    const privKey = sodium.from_base64(sessionStorage.getItem('pk'), sodium.base64_variants.ORIGINAL);

    nonce = sodium.from_base64(nonce, sodium.base64_variants.URLSAFE);

    const ciphertext = sodium.crypto_box_easy(
        plainMessage,
        nonce,
        pubKey,
        privKey
    );

    return {ct:sodium.to_base64(ciphertext, sodium.base64_variants.URLSAFE), nonce:nonce};
}

window.encryptMessage = encryptMessage;