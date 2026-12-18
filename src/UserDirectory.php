<?php

declare(strict_types=1);

/**
 * Copyright 1999-2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @author   Chuck Hagenbuch <chuck@horde.org>
 * @author   Michael Slusarz <slusarz@horde.org>
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use RuntimeException;

/**
 * Queries user existence, lists and searches in a backend's user store.
 *
 * Returns UserEntry objects carrying backend provenance.
 * In multi backend scenarios the caller aggregates results from multiple
 * UserDirectory instances.
 */
interface UserDirectory
{
    /**
     * Check whether a user exists in this backend.
     *
     * @param string $userId The user identifier to look up
     *
     * @return bool True if the user exists in this backend
     *
     * @throws RuntimeException On infrastructure failure (backend unreachable)
     */
    public function exists(string $userId): bool;

    /**
     * List all users known to this backend.
     *
     * Implementations may return a generator to reduce memory use for large
     * directories. Callers should process the result as an iterable.
     *
     * @return iterable<UserEntry> All user entries in this backend
     *
     * @throws RuntimeException On infrastructure failure or a backend listing
     *         error
     */
    public function list(): iterable;

    /**
     * Search for users matching a query string.
     *
     * Search semantics depend on the backend. SQL backends use LIKE, LDAP
     * backends use attribute filters and file based backends use substring
     * matching on usernames.
     *
     * @param string $query The search term, pattern, or filter for the backend
     *
     * @return iterable<UserEntry> Matching user entries, possibly empty
     *
     * @throws RuntimeException On infrastructure failure or a backend search
     *         error
     */
    public function search(string $query): iterable;
}
