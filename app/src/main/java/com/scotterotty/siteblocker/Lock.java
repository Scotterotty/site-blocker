package com.scotterotty.siteblocker;

/** The 30 day wait. Times are milliseconds from an internet clock, not the phone's. */
final class Lock {
    static final long WAIT = 30L * 24 * 60 * 60 * 1000;
    static final long WINDOW = 48L * 60 * 60 * 1000;

    enum State { LOCKED, WAITING, OPEN }

    static State state(long requestedAt, long now) {
        if (requestedAt <= 0) return State.LOCKED;
        long passed = now - requestedAt;
        if (passed < WAIT) return State.WAITING;
        if (passed < WAIT + WINDOW) return State.OPEN;
        return State.LOCKED; // missed the window, start over
    }
}
