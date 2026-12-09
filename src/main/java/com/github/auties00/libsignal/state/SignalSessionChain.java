package com.github.auties00.libsignal.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.libsignal.key.SignalIdentityPrivateKey;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;
import com.github.auties00.libsignal.ratchet.SignalChainKey;
import com.github.auties00.libsignal.ratchet.SignalMessageKey;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * A sending or receiving chain of a session.
 *
 * <p>Instances are immutable: the {@code with*} methods return a copy with the change applied.
 *
 * <p>Wire layout: {@code 1: bytes senderRatchetKey}, {@code 2: bytes senderRatchetKeyPrivate},
 * {@code 3: repeated SignalMessageKey messageKeys}, {@code 4: SignalChainKey chainKey}.
 *
 * @param senderRatchetKey        the ratchet public key of the chain
 * @param senderRatchetKeyPrivate the ratchet private key of a sending chain, or {@code null} for a receiving chain
 * @param messageKeys             the unused message keys of a receiving chain, oldest first, at most
 *                                {@value #MAX_MESSAGE_KEYS}
 * @param chainKey                the chain key that derives the next message key
 */
@ProtobufMessage
public record SignalSessionChain(
        @ProtobufMessage.BytesField(index = 1)
        SignalIdentityPublicKey senderRatchetKey,
        @ProtobufMessage.BytesField(index = 2)
        SignalIdentityPrivateKey senderRatchetKeyPrivate,
        @ProtobufMessage.MessageField(index = 3)
        List<SignalMessageKey> messageKeys,
        @ProtobufMessage.MessageField(index = 4)
        SignalChainKey chainKey
) {
    public static final int MAX_MESSAGE_KEYS = 2000;

    public SignalSessionChain {
        messageKeys = messageKeys == null ? List.of() : List.copyOf(messageKeys);
    }

    public SignalSessionChain(SignalIdentityPublicKey senderRatchetKey, SignalIdentityPrivateKey senderRatchetKeyPrivate, SignalChainKey chainKey) {
        this(senderRatchetKey, senderRatchetKeyPrivate, List.of(), chainKey);
    }

    public boolean hasMessageKey(int index) {
        return findMessageKey(index).isPresent();
    }

    public Optional<SignalMessageKey> findMessageKey(int index) {
        for (var messageKey : messageKeys) {
            if (messageKey.counter() == index) {
                return Optional.of(messageKey);
            }
        }
        return Optional.empty();
    }

    public SignalSessionChain withChainKey(SignalChainKey chainKey) {
        return new SignalSessionChain(senderRatchetKey, senderRatchetKeyPrivate, messageKeys, chainKey);
    }

    public SignalSessionChain withMessageKey(SignalMessageKey messageKey) {
        return withMessageKeys(List.of(messageKey));
    }

    // Each key replaces one with the same counter and goes last; the oldest key is dropped when the chain is full
    public SignalSessionChain withMessageKeys(List<SignalMessageKey> added) {
        if (added.isEmpty()) {
            return this;
        }
        var keys = new ArrayList<>(messageKeys);
        for (var messageKey : added) {
            if (keys.size() == MAX_MESSAGE_KEYS) {
                keys.removeFirst();
            }
            var counter = messageKey.counter();
            keys.removeIf(existing -> existing.counter() == counter);
            keys.add(messageKey);
        }
        return new SignalSessionChain(senderRatchetKey, senderRatchetKeyPrivate, keys, chainKey);
    }

    public SignalSessionChain withoutMessageKey(int index) {
        var keys = new ArrayList<>(messageKeys);
        if (!keys.removeIf(existing -> existing.counter() == index)) {
            return this;
        }
        return new SignalSessionChain(senderRatchetKey, senderRatchetKeyPrivate, keys, chainKey);
    }
}
