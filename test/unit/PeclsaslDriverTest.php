<?php

declare(strict_types=1);

namespace Horde\Auth\Test\Unit;

use Horde\Auth\AuthResultFail;
use Horde\Auth\CredentialValidator;
use Horde\Auth\Peclsasl;
use Horde\Auth\Test\BaseTestCase;
use PHPUnit\Framework\Attributes\CoversClass;

#[CoversClass(Peclsasl::class)]
class PeclsaslDriverTest extends BaseTestCase
{
    public function testImplementsCredentialValidator(): void
    {
        $driver = new Peclsasl();

        $this->assertInstanceOf(CredentialValidator::class, $driver);
    }

    public function testRejectsEmptyPassword(): void
    {
        $driver = new Peclsasl();

        $result = $driver->validate('user', ['password' => '']);

        $this->assertInstanceOf(AuthResultFail::class, $result);
        $this->assertSame('empty_password', $result->get('reason'));
    }
}
