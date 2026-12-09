package com.github.auties00.libsignal.ratchet;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

@ProtobufMessage
public record SignalAliceParameters(
        @ProtobufMessage.MessageField(index = 1)
        SignalIdentityKeyPair ourIdentityKey,
        @ProtobufMessage.MessageField(index = 2)
        SignalIdentityKeyPair ourBaseKey,
        @ProtobufMessage.BytesField(index = 3)
        SignalIdentityPublicKey theirIdentityKey,
        @ProtobufMessage.BytesField(index = 4)
        SignalIdentityPublicKey theirSignedPreKey,
        @ProtobufMessage.BytesField(index = 5)
        SignalIdentityPublicKey theirOneTimePreKey,
        @ProtobufMessage.BytesField(index = 6)
        SignalIdentityPublicKey theirRatchetKey
) {
}
