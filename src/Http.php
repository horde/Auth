<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Chuck Hagenbuch <chuck@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

/**
 * @deprecated Use HtpasswdFile.
 */
class Http extends HtpasswdFile
{
    public function __construct(
        string $htpasswdFile = '',
        string $encryption = 'crypt-des',
    ) {
        parent::__construct($htpasswdFile, $encryption, 'http');
    }
}
