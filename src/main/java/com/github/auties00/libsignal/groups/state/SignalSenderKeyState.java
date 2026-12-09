package com.github.auties00.libsignal.groups.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.daedalus.protobuf.model.ProtobufFieldPresence;
import com.github.auties00.daedalus.protobuf.model.ProtobufVersion;
import com.github.auties00.libsignal.groups.ratchet.SignalSenderChainKey;
import com.github.auties00.libsignal.groups.ratchet.SignalSenderMessageKey;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * One sender key: its chain, its signature key and the message keys of skipped iterations.
 *
 * <p>Instances are immutable: the {@code with*} methods return a copy with the change applied.
 *
 * <p>Wire layout: {@code 1: uint32 id}, {@code 2: SignalSenderChainKey senderChainKey},
 * {@code 3: SignalIdentityKeyPair signatureKey}, {@code 4: repeated SignalSenderMessageKey messageKeys}.
 *
 * @param id             the sender key id
 * @param senderChainKey the chain key that derives the next message key
 * @param signatureKey   the signature key; its private key is {@code null} for a key received from another device
 * @param messageKeys    the message keys of skipped iterations, oldest first, at most {@value #MAX_MESSAGE_KEYS}
 */
@ProtobufMessage(version = ProtobufVersion.EDITION_2023)
public record SignalSenderKeyState(
        @ProtobufMessage.Uint32Field(index = 1, fieldPresence = ProtobufFieldPresence.IMPLICIT)
        int id,
        @ProtobufMessage.MessageField(index = 2)
        SignalSenderChainKey senderChainKey,
        @ProtobufMessage.MessageField(index = 3)
        SignalIdentityKeyPair signatureKey,
        @ProtobufMessage.MessageField(index = 4)
        List<SignalSenderMessageKey> messageKeys
) {
    public static final int MAX_MESSAGE_KEYS = 2000;

    public SignalSenderKeyState {
        messageKeys = messageKeys == null ? List.of() : List.copyOf(messageKeys);
    }

    public SignalSenderKeyState(int id, SignalSenderChainKey senderChainKey, SignalIdentityKeyPair signatureKey) {
        this(id, senderChainKey, signatureKey, List.of());
    }

    public boolean hasMessageKey(int iteration) {
        return findMessageKey(iteration).isPresent();
    }

    public Optional<SignalSenderMessageKey> findMessageKey(int iteration) {
        for (var messageKey : messageKeys) {
            if (messageKey.iteration() == iteration) {
                return Optional.of(messageKey);
            }
        }
        return Optional.empty();
    }

    public SignalSenderKeyState withSenderChainKey(SignalSenderChainKey senderChainKey) {
        return new SignalSenderKeyState(id, senderChainKey, signatureKey, messageKeys);
    }

    public SignalSenderKeyState withMessageKey(SignalSenderMessageKey messageKey) {
        return withMessageKeys(List.of(messageKey));
    }

    // Each key replaces one with the same iteration and goes last; the oldest key is dropped when the state is full
    public SignalSenderKeyState withMessageKeys(List<SignalSenderMessageKey> added) {
        if (added.isEmpty()) {
            return this;
        }
        var keys = new ArrayList<>(messageKeys);
        for (var messageKey : added) {
            if (keys.size() == MAX_MESSAGE_KEYS) {
                keys.removeFirst();
            }
            var iteration = messageKey.iteration();
            keys.removeIf(existing -> existing.iteration() == iteration);
            keys.add(messageKey);
        }
        return new SignalSenderKeyState(id, senderChainKey, signatureKey, keys);
    }

    public SignalSenderKeyState withoutMessageKey(int iteration) {
        var keys = new ArrayList<>(messageKeys);
        if (!keys.removeIf(existing -> existing.iteration() == iteration)) {
            return this;
        }
        return new SignalSenderKeyState(id, senderChainKey, signatureKey, keys);
    }
}
