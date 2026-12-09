package com.github.auties00.libsignal.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;
import com.github.auties00.libsignal.key.SignalIdentityPublicKey;
import com.github.auties00.libsignal.ratchet.SignalRootKey;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The state of one session with a remote device.
 *
 * <p>Instances are immutable: the {@code with*} methods, and {@code SignalSessionStateSpec.of().newBuilder(state)},
 * return a copy with the change applied. Every component except {@code receiverChains} is {@code null} when unset.
 *
 * <p>Wire layout: {@code 1: uint32 sessionVersion}, {@code 2: bytes localIdentityPublic},
 * {@code 3: bytes remoteIdentityPublic}, {@code 4: bytes rootKey}, {@code 5: uint32 previousCounter},
 * {@code 6: SignalSessionChain senderChain}, {@code 7: repeated SignalSessionChain receiverChains},
 * {@code 8: SignalPendingKeyExchange pendingKeyExchange}, {@code 9: SignalPendingPreKey pendingPreKey},
 * {@code 10: uint32 remoteRegistrationId}, {@code 11: uint32 localRegistrationId}, {@code 12: bool needsRefresh},
 * {@code 13: bytes baseKey}.
 *
 * @param sessionVersion       the session version, or {@code null} for the default, {@value #DEFAULT_SESSION_VERSION}
 * @param localIdentityPublic  the identity key of this device
 * @param remoteIdentityPublic the identity key of the remote device
 * @param rootKey              the root key of the ratchet
 * @param previousCounter      the length of the previous sending chain
 * @param senderChain          the sending chain
 * @param receiverChains       the receiving chains, least recently used first, at most {@value #MAX_RECEIVER_CHAINS}
 * @param pendingKeyExchange   the pending key exchange
 * @param pendingPreKey        the pre-keys of a session this side initiated and the other side has not answered
 * @param remoteRegistrationId the registration id of the remote device
 * @param localRegistrationId  the registration id of this device
 * @param needsRefresh         whether the session must be refreshed
 * @param baseKey              the serialized base key of the session initiator
 */
@ProtobufMessage
public record SignalSessionState(
        @ProtobufMessage.Uint32Field(index = 1)
        Integer sessionVersion,
        @ProtobufMessage.BytesField(index = 2)
        SignalIdentityPublicKey localIdentityPublic,
        @ProtobufMessage.BytesField(index = 3)
        SignalIdentityPublicKey remoteIdentityPublic,
        @ProtobufMessage.BytesField(index = 4)
        SignalRootKey rootKey,
        @ProtobufMessage.Uint32Field(index = 5)
        Integer previousCounter,
        @ProtobufMessage.MessageField(index = 6)
        SignalSessionChain senderChain,
        @ProtobufMessage.MessageField(index = 7)
        List<SignalSessionChain> receiverChains,
        @ProtobufMessage.MessageField(index = 8)
        SignalPendingKeyExchange pendingKeyExchange,
        @ProtobufMessage.MessageField(index = 9)
        SignalPendingPreKey pendingPreKey,
        @ProtobufMessage.Uint32Field(index = 10)
        Integer remoteRegistrationId,
        @ProtobufMessage.Uint32Field(index = 11)
        Integer localRegistrationId,
        @ProtobufMessage.BoolField(index = 12)
        Boolean needsRefresh,
        @ProtobufMessage.BytesField(index = 13)
        byte[] baseKey
) {
    public static final int DEFAULT_SESSION_VERSION = 2;

    public static final int MAX_RECEIVER_CHAINS = 5;

    public SignalSessionState {
        receiverChains = receiverChains == null ? List.of() : List.copyOf(receiverChains);
    }

    /**
     * Constructs a blank state, the state of a session that was never initialized.
     */
    public SignalSessionState() {
        this(null, null, null, null, null, null, List.of(), null, null, null, null, null, null);
    }

    /**
     * {@return the session version, or {@value #DEFAULT_SESSION_VERSION} when unset}
     */
    public int sessionVersionOrDefault() {
        return Objects.requireNonNullElse(sessionVersion, DEFAULT_SESSION_VERSION);
    }

    /**
     * {@return whether the state was never initialized: every component is unset}
     */
    public boolean isBlank() {
        return sessionVersion == null
                && localIdentityPublic == null
                && remoteIdentityPublic == null
                && rootKey == null
                && previousCounter == null
                && senderChain == null
                && receiverChains.isEmpty()
                && pendingKeyExchange == null
                && pendingPreKey == null
                && remoteRegistrationId == null
                && localRegistrationId == null
                && needsRefresh == null
                && baseKey == null;
    }

    public Optional<SignalSessionChain> findSenderChain() {
        return Optional.ofNullable(senderChain);
    }

    public Optional<SignalPendingPreKey> findPendingPreKey() {
        return Optional.ofNullable(pendingPreKey);
    }

    public Optional<SignalPendingKeyExchange> findPendingKeyExchange() {
        return Optional.ofNullable(pendingKeyExchange);
    }

    public Optional<SignalSessionChain> findReceiverChain(SignalIdentityPublicKey senderEphemeral) {
        if (senderEphemeral == null) {
            return Optional.empty();
        }
        for (var chain : receiverChains) {
            if (Objects.equals(chain.senderRatchetKey(), senderEphemeral)) {
                return Optional.of(chain);
            }
        }
        return Optional.empty();
    }

    /**
     * Returns a copy whose receiving chains end with {@code chain}.
     *
     * <p>A chain with the same ratchet key is replaced. When the state already holds
     * {@value #MAX_RECEIVER_CHAINS} chains, the least recently used one is dropped first.
     *
     * @param chain the chain to add
     * @return the copy
     */
    public SignalSessionState withReceiverChain(SignalSessionChain chain) {
        Objects.requireNonNull(chain, "chain cannot be null");
        var chains = new ArrayList<>(receiverChains);
        if (chains.size() == MAX_RECEIVER_CHAINS) {
            chains.removeFirst();
        }
        chains.removeIf(existing -> Objects.equals(existing.senderRatchetKey(), chain.senderRatchetKey()));
        chains.add(chain);
        return withReceiverChains(chains);
    }

    /**
     * Returns a copy where the receiving chain with the ratchet key of {@code chain} is replaced by it and
     * becomes the most recently used one.
     *
     * <p>Unlike {@link #withReceiverChain(SignalSessionChain)}, no chain is dropped.
     *
     * @param chain the updated chain
     * @return the copy
     */
    public SignalSessionState withUpdatedReceiverChain(SignalSessionChain chain) {
        Objects.requireNonNull(chain, "chain cannot be null");
        var chains = new ArrayList<>(receiverChains);
        chains.removeIf(existing -> Objects.equals(existing.senderRatchetKey(), chain.senderRatchetKey()));
        chains.add(chain);
        return withReceiverChains(chains);
    }

    public SignalSessionState withReceiverChains(List<SignalSessionChain> receiverChains) {
        return new SignalSessionState(sessionVersion, localIdentityPublic, remoteIdentityPublic, rootKey, previousCounter, senderChain, receiverChains, pendingKeyExchange, pendingPreKey, remoteRegistrationId, localRegistrationId, needsRefresh, baseKey);
    }

    public SignalSessionState withSenderChain(SignalSessionChain senderChain) {
        return new SignalSessionState(sessionVersion, localIdentityPublic, remoteIdentityPublic, rootKey, previousCounter, senderChain, receiverChains, pendingKeyExchange, pendingPreKey, remoteRegistrationId, localRegistrationId, needsRefresh, baseKey);
    }

    public SignalSessionState withRootKey(SignalRootKey rootKey) {
        return new SignalSessionState(sessionVersion, localIdentityPublic, remoteIdentityPublic, rootKey, previousCounter, senderChain, receiverChains, pendingKeyExchange, pendingPreKey, remoteRegistrationId, localRegistrationId, needsRefresh, baseKey);
    }

    public SignalSessionState withPreviousCounter(Integer previousCounter) {
        return new SignalSessionState(sessionVersion, localIdentityPublic, remoteIdentityPublic, rootKey, previousCounter, senderChain, receiverChains, pendingKeyExchange, pendingPreKey, remoteRegistrationId, localRegistrationId, needsRefresh, baseKey);
    }

    public SignalSessionState withPendingPreKey(SignalPendingPreKey pendingPreKey) {
        return new SignalSessionState(sessionVersion, localIdentityPublic, remoteIdentityPublic, rootKey, previousCounter, senderChain, receiverChains, pendingKeyExchange, pendingPreKey, remoteRegistrationId, localRegistrationId, needsRefresh, baseKey);
    }

    @Override
    public boolean equals(Object o) {
        return o == this || o instanceof SignalSessionState that && SignalSessionStateSpec.of().equals(this, that);
    }

    @Override
    public int hashCode() {
        return SignalSessionStateSpec.of().hashCode(this);
    }
}
