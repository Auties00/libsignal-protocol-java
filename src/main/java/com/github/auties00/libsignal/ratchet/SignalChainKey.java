package com.github.auties00.libsignal.ratchet;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;
import com.github.auties00.daedalus.typesystem.jdk.support.javax.crypto.SecretKeyMixinSpec;
import com.github.auties00.libsignal.util.HKDF;

import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;

/**
 * A symmetric ratchet chain key.
 *
 * <p>Wire layout: {@code 1: uint32 index}, {@code 2: bytes key}.
 *
 * @param index the index of the next message key this chain derives
 * @param key   the HMAC-SHA256 chain key
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalChainKey(
        @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int index,
        @ProtobufMessage.BytesField(index = 2)
        @SecretKeyMixinSpec.Parameters(algorithm = "HmacSHA256")
        SecretKeySpec key
) {
    private static final byte[] MESSAGE_KEY_SEED = {0x01};
    private static final byte[] CHAIN_KEY_SEED = {0x02};
    private static final byte[] MESSAGE_KEY_INFO = "WhisperMessageKeys".getBytes(StandardCharsets.UTF_8);

    public SignalChainKey next(Mac mac) {
        try {
            mac.init(key);
            var nextKey = new SecretKeySpec(mac.doFinal(CHAIN_KEY_SEED), "HmacSHA256");
            return new SignalChainKey(index + 1, nextKey);
        }catch (InvalidKeyException e) {
            throw new InternalError(e);
        }
    }

    public SignalMessageKey toMessageKeys(int version, Mac mac) {
        try {
            mac.init(key);
            var inputKeyMaterial = mac.doFinal(MESSAGE_KEY_SEED);
            var data = HKDF.deriveSecrets(version, mac, inputKeyMaterial, MESSAGE_KEY_INFO, 80);
            var cipherKey = new SecretKeySpec(data, 0, 32, "AES");
            var macKey = new SecretKeySpec(data, 32, 32, "HmacSHA256");
            var iv = new IvParameterSpec(data, 64,  16);
            return new SignalMessageKey(index, cipherKey, macKey, iv);
        }catch (InvalidKeyException e) {
            throw new InternalError(e);
        }
    }
}
