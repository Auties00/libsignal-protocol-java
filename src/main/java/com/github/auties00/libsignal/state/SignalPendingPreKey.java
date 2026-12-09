package com.github.auties00.libsignal.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

/**
 * The pre-keys of a session this side initiated and the other side has not yet answered.
 *
 * <p>Wire layout: {@code 1: uint32 preKeyId}, {@code 2: bytes baseKey}, {@code 3: int32 signedKeyId}.
 *
 * @param preKeyId    the one-time pre-key id, or {@code null} when the bundle had none
 * @param baseKey     the base key this side generated
 * @param signedKeyId the signed pre-key id
 */
@ProtobufMessage
public record SignalPendingPreKey(
        @ProtobufMessage.Uint32Field(index = 1)
        Integer preKeyId,
        @ProtobufMessage.BytesField(index = 2)
        SignalIdentityPublicKey baseKey,
        @ProtobufMessage.Int32Field(index = 3)
        Integer signedKeyId
) {
}
