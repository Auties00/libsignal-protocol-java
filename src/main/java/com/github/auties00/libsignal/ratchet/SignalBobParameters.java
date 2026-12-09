package com.github.auties00.libsignal.ratchet;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

@ProtobufMessage
public record SignalBobParameters(
        @ProtobufMessage.MessageField(index = 1)
        SignalIdentityKeyPair ourIdentityKey,
        @ProtobufMessage.MessageField(index = 2)
        SignalIdentityKeyPair ourSignedPreKey,
        @ProtobufMessage.MessageField(index = 3)
        SignalIdentityKeyPair ourOneTimePreKey,
        @ProtobufMessage.MessageField(index = 4)
        SignalIdentityKeyPair ourRatchetKey,
        @ProtobufMessage.BytesField(index = 5)
        SignalIdentityPublicKey theirIdentityKey,
        @ProtobufMessage.BytesField(index = 6)
        SignalIdentityPublicKey theirBaseKey
) {
}
