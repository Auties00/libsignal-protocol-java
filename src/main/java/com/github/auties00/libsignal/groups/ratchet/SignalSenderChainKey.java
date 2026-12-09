package com.github.auties00.libsignal.groups.ratchet;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;
import com.github.auties00.daedalus.typesystem.jdk.support.javax.crypto.SecretKeyMixinSpec;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;

/**
 * The chain key of a sender key state.
 *
 * <p>Wire layout: {@code 1: uint32 iteration}, {@code 2: bytes seed}.
 *
 * @param iteration the iteration of the next message key this chain derives
 * @param seed      the HMAC-SHA256 chain key
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalSenderChainKey(
        @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int iteration,
        @ProtobufMessage.BytesField(index = 2)
        @SecretKeyMixinSpec.Parameters(algorithm = "HmacSHA256")
        SecretKeySpec seed
) {
    private static final byte[] MESSAGE_KEY_SEED = {0x01};
    private static final byte[] CHAIN_KEY_SEED = {0x02};

    public SignalSenderMessageKey toSenderMessageKey(Mac mac) {
        try {
            mac.init(seed);
            var messageKeySeed = mac.doFinal(MESSAGE_KEY_SEED);
            return new SignalSenderMessageKey(iteration, messageKeySeed);
        } catch (InvalidKeyException e) {
            throw new InternalError(e);
        }
    }

    public SignalSenderChainKey next(Mac mac) {
        try {
            mac.init(seed);
            var nextSeed = new SecretKeySpec(mac.doFinal(CHAIN_KEY_SEED), "HmacSHA256");
            return new SignalSenderChainKey(iteration + 1, nextSeed);
        } catch (InvalidKeyException e) {
            throw new InternalError(e);
        }
    }
}
