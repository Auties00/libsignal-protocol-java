package com.github.auties00.libsignal.ratchet;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

@ProtobufMessage
public record SignalSymmetricParameters(
        @ProtobufMessage.MessageField(index = 1)
        SignalIdentityKeyPair ourBaseKey,
        @ProtobufMessage.MessageField(index = 2)
        SignalIdentityKeyPair ourRatchetKey,
        @ProtobufMessage.MessageField(index = 3)
        SignalIdentityKeyPair ourIdentityKey,
        @ProtobufMessage.BytesField(index = 4)
        SignalIdentityPublicKey theirBaseKey,
        @ProtobufMessage.BytesField(index = 5)
        SignalIdentityPublicKey theirRatchetKey,
        @ProtobufMessage.BytesField(index = 6)
        SignalIdentityPublicKey theirIdentityKey
) {
}
