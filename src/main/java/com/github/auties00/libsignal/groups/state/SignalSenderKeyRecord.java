package com.github.auties00.libsignal.groups.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.libsignal.groups.ratchet.SignalSenderChainKey;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;

import javax.crypto.spec.SecretKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The sender keys of one sender in one group.
 *
 * <p>Instances are immutable: the {@code with*} methods return a copy with the change applied.
 *
 * <p>Wire layout: {@code 1: repeated SignalSenderKeyState senderKeyStates}.
 *
 * @param senderKeyStates the states, newest first, at most {@value #MAX_STATES}
 */
@ProtobufMessage
public record SignalSenderKeyRecord(
        @ProtobufMessage.MessageField(index = 1)
        List<SignalSenderKeyState> senderKeyStates
) {
    public static final int MAX_STATES = 5;

    public SignalSenderKeyRecord {
        senderKeyStates = senderKeyStates == null ? List.of() : List.copyOf(senderKeyStates);
    }

    /**
     * Constructs a record without states.
     */
    public SignalSenderKeyRecord() {
        this(List.of());
    }

    public boolean isEmpty() {
        return senderKeyStates.isEmpty();
    }

    /**
     * {@return the newest state, or empty when the record has none}
     */
    public Optional<SignalSenderKeyState> findSenderKeyState() {
        return senderKeyStates.isEmpty() ? Optional.empty() : Optional.of(senderKeyStates.getFirst());
    }

    public Optional<SignalSenderKeyState> findSenderKeyStateById(int keyId) {
        for (var state : senderKeyStates) {
            if (state.id() == keyId) {
                return Optional.of(state);
            }
        }
        return Optional.empty();
    }

    /**
     * Returns a copy whose newest state is {@code senderKeyState}.
     *
     * <p>A state with the same id is replaced. When the record already holds {@value #MAX_STATES} states, the
     * oldest one is dropped first.
     *
     * @param senderKeyState the state to add
     * @return the copy
     */
    public SignalSenderKeyRecord withSenderKeyState(SignalSenderKeyState senderKeyState) {
        Objects.requireNonNull(senderKeyState, "senderKeyState cannot be null");
        var states = new ArrayList<>(senderKeyStates);
        if (states.size() == MAX_STATES) {
            states.removeLast();
        }
        states.removeIf(existing -> existing.id() == senderKeyState.id());
        states.addFirst(senderKeyState);
        return new SignalSenderKeyRecord(states);
    }

    /**
     * Returns a copy whose newest state is a state received from another device.
     *
     * @param id           the sender key id
     * @param iteration    the iteration of the chain key
     * @param chainKey     the chain key
     * @param signatureKey the public signature key
     * @return the copy
     */
    public SignalSenderKeyRecord withSenderKeyState(int id, int iteration, SecretKeySpec chainKey, SignalIdentityPublicKey signatureKey) {
        return withSenderKeyState(newState(id, iteration, chainKey, new SignalIdentityKeyPair(signatureKey)));
    }

    /**
     * {@return a copy whose only state is a new state of this device}
     *
     * @param id           the sender key id
     * @param iteration    the iteration of the chain key
     * @param chainKey     the chain key
     * @param signatureKey the signature key pair
     */
    public SignalSenderKeyRecord withOnlySenderKeyState(int id, int iteration, SecretKeySpec chainKey, SignalIdentityKeyPair signatureKey) {
        return new SignalSenderKeyRecord(List.of(newState(id, iteration, chainKey, signatureKey)));
    }

    /**
     * Returns a copy where the state with the id of {@code senderKeyState} is replaced by it, in the same position.
     *
     * @param senderKeyState the updated state
     * @return the copy
     * @throws IllegalArgumentException if the record has no state with that id
     */
    public SignalSenderKeyRecord withUpdatedSenderKeyState(SignalSenderKeyState senderKeyState) {
        Objects.requireNonNull(senderKeyState, "senderKeyState cannot be null");
        var states = new ArrayList<>(senderKeyStates);
        for (var i = 0; i < states.size(); i++) {
            if (states.get(i).id() == senderKeyState.id()) {
                states.set(i, senderKeyState);
                return new SignalSenderKeyRecord(states);
            }
        }
        throw new IllegalArgumentException("No sender key state with id " + senderKeyState.id());
    }

    private static SignalSenderKeyState newState(int id, int iteration, SecretKeySpec chainKey, SignalIdentityKeyPair signatureKey) {
        var senderChainKey = new SignalSenderChainKey(iteration, toHmacKey(chainKey));
        return new SignalSenderKeyState(id, senderChainKey, signatureKey);
    }

    // The chain key arrives as an AES key from a distribution message; the chain uses it as an HMAC key
    private static SecretKeySpec toHmacKey(SecretKeySpec chainKey) {
        Objects.requireNonNull(chainKey, "chainKey cannot be null");
        return "HmacSHA256".equalsIgnoreCase(chainKey.getAlgorithm()) ? chainKey : new SecretKeySpec(chainKey.getEncoded(), "HmacSHA256");
    }
}
