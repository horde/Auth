<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

/**
 * Features an authentication driver can have.
 */
enum Capability: string
{
    case CanAuthenticate = 'can_authenticate';
    case CanAuthenticateTransparently = 'can_authenticate_transparently';
    case CanCheckUserExists = 'can_check_user_exists';
    case CanListAll = 'can_list_all';
    case CanListPaged = 'can_list_paged';
    case CanSearchAll = 'can_search_all';
    case CanSearchPaged = 'can_search_paged';
    case CanCreateUsers = 'can_create_users';
    case CanDeleteUsers = 'can_delete_users';
    case CanRenameUsers = 'can_rename_users';
    case CanUpdateUsers = 'can_update_users';
    case CanChangePassword = 'can_change_password';
    case CanResetPassword = 'can_reset_password';
    case CanReceivePasswordHash = 'can_receive_password_hash';
    case CanExposePasswordHash = 'can_expose_password_hash';
    case CanSoftExpirePassword = 'can_soft_expire_password';
    case CanHardExpirePassword = 'can_hard_expire_password';
    case CanLockUser = 'can_lock_user';
}
