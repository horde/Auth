<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth\Test\Unit;

use Horde\Auth\AuthResultSuccess;
use Horde\Auth\Capability;
use Horde\Auth\CredentialValidator;
use Horde\Auth\HtpasswdFile;
use Horde\Auth\Test\BaseTestCase;
use Horde\Auth\Transparent;
use Horde\Auth\UserList;
use Horde\Auth\UserSearch;
use PHPUnit\Framework\Attributes\CoversClass;
use Psr\Http\Message\ServerRequestInterface;

#[CoversClass(HtpasswdFile::class)]
class HtpasswdFileTest extends BaseTestCase
{
    public function testFileSupportsModernCapabilities(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'htpasswd_');
        file_put_contents($file, "bob:" . crypt('b', 'xy') . "\nalice:" . crypt('a', 'ab') . "\n");

        try {
            $driver = new HtpasswdFile($file);
            self::assertInstanceOf(CredentialValidator::class, $driver);
            self::assertInstanceOf(Transparent::class, $driver);
            self::assertInstanceOf(UserList::class, $driver);
            self::assertInstanceOf(UserSearch::class, $driver);
            self::assertTrue($driver->getCapabilities()->has(Capability::CanListPaged));
            self::assertSame(['alice'], array_map(
                static fn ($entry): string => $entry->getUserId(),
                iterator_to_array($driver->list(0, 1)),
            ));
        } finally {
            unlink($file);
        }
    }

    public function testTransparentAuthenticationUsesHtpasswdPassword(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'htpasswd_');
        file_put_contents($file, "alice:" . crypt('secret', 'ab') . "\n");
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getServerParams')->willReturn([
            'PHP_AUTH_USER' => 'alice',
            'PHP_AUTH_PW' => 'secret',
        ]);

        try {
            $result = (new HtpasswdFile($file))->extractIdentity($request);
            self::assertInstanceOf(AuthResultSuccess::class, $result);
            self::assertSame('alice', $result->getNativeKey());
        } finally {
            unlink($file);
        }
    }
}
