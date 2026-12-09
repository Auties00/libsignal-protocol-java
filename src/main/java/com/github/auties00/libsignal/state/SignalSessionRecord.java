package com.github.auties00.libsignal.state;

import com.github.auties00.daedalus.protobuf.annotation.ProtobufMessage;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * A session with a remote device: its current state and the states it replaced.
 *
 * <p>Instances are immutable: the {@code with*} methods return a copy with the change applied.
 *
 * <p>Wire layout: {@code 1: SignalSessionState sessionState}, {@code 2: repeated SignalSessionState previousStates}.
 *
 * @param sessionState   the current state, blank for a session that was never initialized
 * @param previousStates the states the current one replaced, most recent first, at most
 *                       {@value #ARCHIVED_STATES_MAX_LENGTH}
 */
@ProtobufMessage
public record SignalSessionRecord(
        @ProtobufMessage.MessageField(index = 1)
        SignalSessionState sessionState,
        @ProtobufMessage.MessageField(index = 2)
        List<SignalSessionState> previousStates
) {
    public static final int ARCHIVED_STATES_MAX_LENGTH = 40;

    public SignalSessionRecord {
        sessionState = sessionState == null ? new SignalSessionState() : sessionState;
        previousStates = previousStates == null ? List.of() : List.copyOf(previousStates);
    }

    /**
     * Constructs a record whose current state is blank and that has no previous state.
     */
    public SignalSessionRecord() {
        this(new SignalSessionState(), List.of());
    }

    /**
     * Constructs a record with {@code sessionState} as its current state and no previous state.
     *
     * @param sessionState the current state
     */
    public SignalSessionRecord(SignalSessionState sessionState) {
        this(sessionState, List.of());
    }

    public boolean hasSessionState(int version, byte[] aliceBaseKey) {
        if (sessionState.sessionVersionOrDefault() == version && Arrays.equals(aliceBaseKey, sessionState.baseKey())) {
            return true;
        }

        return previousStates.stream()
                .anyMatch(state -> state.sessionVersionOrDefault() == version
                        && Arrays.equals(aliceBaseKey, state.baseKey()));
    }

    /**
     * {@return whether the record holds no session yet: its current state is blank and it has no previous state}
     *
     * <p>A fresh record is initialized in place, without archiving its blank state.
     */
    public boolean isFresh() {
        return previousStates.isEmpty() && sessionState.isBlank();
    }

    /**
     * {@return a copy whose current state is blank and whose previous states start with the current one}
     */
    public SignalSessionRecord withArchivedCurrentState() {
        var states = new ArrayList<SignalSessionState>(previousStates.size() + 1);
        states.add(sessionState);
        states.addAll(previousStates);
        if (states.size() > ARCHIVED_STATES_MAX_LENGTH) {
            states.removeLast();
        }
        return new SignalSessionRecord(new SignalSessionState(), states);
    }

    /**
     * Returns a copy where the previous state at {@code index} is replaced by {@code promotedState}, which becomes
     * the current state, and the current state becomes the most recent previous state.
     *
     * @param index         the position of the previous state to promote
     * @param promotedState the state that replaces it
     * @return the copy
     * @throws IndexOutOfBoundsException if {@code index} is not the position of a previous state
     */
    public SignalSessionRecord withPromotedState(int index, SignalSessionState promotedState) {
        Objects.requireNonNull(promotedState, "promotedState cannot be null");
        var states = new ArrayList<>(previousStates);
        states.remove(index);
        states.addFirst(sessionState);
        if (states.size() > ARCHIVED_STATES_MAX_LENGTH) {
            states.removeLast();
        }
        return new SignalSessionRecord(promotedState, states);
    }

    public SignalSessionRecord withSessionState(SignalSessionState sessionState) {
        return new SignalSessionRecord(sessionState, previousStates);
    }

    public SignalSessionRecord withoutPreviousStates() {
        return new SignalSessionRecord(sessionState, List.of());
    }
}
