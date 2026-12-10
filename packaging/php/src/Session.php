<?php

/**
 * Passbolt ~ Open source password manager for teams
 * Copyright (c) Passbolt SA (https://www.passbolt.com)
 *
 * Licensed under GNU Affero General Public License version 3 of the or any later version.
 * For full copyright and license information, please see the LICENSE
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
 * @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
 * @link          https://www.passbolt.com Passbolt(tm)
 * @since         0.1.1
 */

declare(strict_types=1);

namespace Passbolt;

/**
 * A session on a Passbolt server, logged in with GPGAuth: read, write and share its resources,
 * folders, users and groups. The records come back as arrays, in the shape of the JavaScript
 * package; the calls block until the server answers.
 *
 *     $session = Session::login($url, file_get_contents('private.asc'), $passphrase);
 *     foreach ($session->listResourceViews(['search' => 'github']) as $view) {
 *         echo $view['name'], PHP_EOL;
 *     }
 *     $session->logout();
 *
 * The session is released when the object is destroyed; `logout()` ends it on the server too.
 */
final class Session
{
    private function __construct(
        private readonly int $session,
        /** The ID of the logged-in user. */
        public readonly string $userId,
        /** The server URL. */
        public readonly string $baseUrl,
    ) {
    }

    /**
     * Log in with GPGAuth. `$options`:
     * - `totpCode`: a TOTP code answering the MFA challenge; `mfaTotpToken`: the base32 TOTP
     *   secret computing the codes;
     * - `serverPublicKey`: the armored server key pinned with `Passbolt::fetchServerKey`;
     *   each login then checks the server holds its private key;
     * - `metadataKeyFingerprint`: the shared metadata key pinned with
     *   `metadataKeyFingerprint()`;
     * - `tlsSkipVerify`, `proxy`, `timeoutSeconds` (60 by default, 0 for none),
     *   `clientCertificatePem` and `clientKeyPem` (mTLS).
     *
     * @param array<string, mixed> $options
     * @throws PassboltException
     */
    public static function login(
        string $serverUrl,
        string $privateKeyArmored,
        string $passphrase,
        array $options = [],
    ): self {
        $args = [
            'serverUrl' => $serverUrl,
            'privateKeyArmored' => $privateKeyArmored,
            'passphrase' => $passphrase,
        ];
        if ($options !== []) {
            $args['options'] = $options;
        }
        $login = Native::call('login', $args);
        return new self($login['session'], $login['userId'], $login['baseUrl']);
    }

    public function __destruct()
    {
        Native::call('close', [], $this->session);
    }

    /**
     * @param array<string, mixed> $args
     * @throws PassboltException
     */
    private function call(string $op, array $args = []): mixed
    {
        return Native::call($op, $args, $this->session);
    }

    /**
     * `['filter' => …]`, without the key when there is none.
     *
     * @param array<string, mixed> $filter
     * @return array<string, mixed>
     */
    private static function filter(array $filter): array
    {
        return $filter === [] ? [] : ['filter' => $filter];
    }

    // ── Session ──────────────────────────────────────────────────────────

    /** End the session on the server. */
    public function logout(): void
    {
        $this->call('logout');
    }

    /** Keep the session alive, as the browser extension does every few minutes. */
    public function keepAlive(): void
    {
        $this->call('keepAlive');
    }

    /** Whether the session is still valid. */
    public function checkAuth(): bool
    {
        return $this->call('checkAuth');
    }

    /** @return array<string, mixed> The logged-in user. */
    public function getMe(): array
    {
        return $this->call('getMe');
    }

    /** The fingerprint of the active shared metadata key, to pin; null without one. */
    public function metadataKeyFingerprint(): ?string
    {
        return $this->call('metadataKeyFingerprint');
    }

    // ── Resources ────────────────────────────────────────────────────────

    /**
     * All resources, with their secrets and permissions. `$filter`: `search`,
     * `favoritesOnly`, `ownedByMe`.
     *
     * @param array<string, mixed> $filter
     * @return list<array<string, mixed>>
     */
    public function listResources(array $filter = []): array
    {
        return $this->call('listResources', self::filter($filter));
    }

    /** @return array<string, mixed> */
    public function getResource(string $id): array
    {
        return $this->call('getResource', ['id' => $id]);
    }

    /**
     * @param list<string> $ids
     * @return list<array<string, mixed>>
     */
    public function getResourcesByIds(array $ids): array
    {
        return $this->call('getResourcesByIds', ['ids' => $ids]);
    }

    /** @return list<array<string, mixed>> */
    public function getResourcePermissions(string $id): array
    {
        return $this->call('getResourcePermissions', ['id' => $id]);
    }

    /**
     * The secret of a resource `listResources` gave: `password`, `description`, `totp`.
     *
     * @param array<string, mixed> $resource
     * @return array<string, mixed>
     */
    public function decryptResourceSecret(array $resource): array
    {
        return $this->call('decryptResourceSecret', ['resource' => $resource]);
    }

    /**
     * A resource with its v5 metadata and its secret decrypted, for every resource type:
     * `name`, `username`, `uris`, `description`, `password`, `metadata`, `secret`…
     *
     * @return array<string, mixed>
     */
    public function getResourceView(string $id): array
    {
        return $this->call('getResourceView', ['id' => $id]);
    }

    /**
     * Resources with their v5 metadata decrypted, searched by their decrypted name; their
     * secrets too with `withSecrets`. A resource that cannot be decrypted has an `error`.
     * `$filter`: `search`, `withSecrets`.
     *
     * @param array<string, mixed> $filter
     * @return list<array<string, mixed>>
     */
    public function listResourceViews(array $filter = []): array
    {
        return $this->call('listResourceViews', self::filter($filter));
    }

    /**
     * Create a resource of any type from its fields: `name`, `resource_type`, `username`,
     * `uris`, `password`, `totp`, `note`, `pin_code`, `custom_fields`, `folder_parent_id`…
     * The type follows the fields and the server's default version when not given.
     *
     * @param array<string, mixed> $newResource
     * @return array<string, mixed> The created resource.
     */
    public function createResource(array $newResource): array
    {
        return $this->call('createResource', ['newResource' => $newResource]);
    }

    /**
     * The passkey settings of the organization.
     *
     * @return array{enabled: bool, userVerificationPolicy: string, interceptionEnabled: bool}
     *     `userVerificationPolicy` is `user_choice` when each user chooses, else `strict`.
     */
    public function passkeySettings(): array
    {
        return $this->call('passkeySettings');
    }

    /**
     * How the user chose to be verified when a website requires it: `strict`, `non_strict`, or
     * null until they choose.
     */
    public function passkeyVerificationPreference(): ?string
    {
        return $this->call('passkeyVerificationPreference');
    }

    /**
     * Choose how the user is verified when a website requires it, `strict` or `non_strict`,
     * when the organization lets users choose; an `API` error 403 otherwise.
     */
    public function setPasskeyVerificationPreference(string $preference): void
    {
        $this->call('setPasskeyVerificationPreference', ['preference' => $preference]);
    }

    /** Whether the server keeps passkeys: it lists their resource type. */
    public function passkeysAvailable(): bool
    {
        return $this->call('passkeysAvailable');
    }

    /**
     * The passkeys of the user answering the request options of the website at `$origin`
     * (`https://example.com`), as `PublicKeyCredentialRequestOptionsJSON`, for the user to choose
     * one. Without their secrets: the secret of a passkey is never disclosed.
     *
     * @param array<string, mixed> $options
     * @return list<array<string, mixed>>
     */
    public function findPasskeysForRequest(string $origin, array $options): array
    {
        return $this->call('findPasskeysForRequest', ['origin' => $origin, 'options' => $options]);
    }

    /**
     * Register a new passkey with the website at `$origin`, from the
     * `PublicKeyCredentialCreationOptionsJSON` it gave `navigator.credentials.create()`, and keep
     * it as a personal passkey resource. `$userVerified`: the user was verified for it.
     *
     * @param array<string, mixed> $options
     * @return array{resourceId: string, response: array<string, mixed>} `response` is what
     *     `create()` resolves to.
     */
    public function registerPasskey(
        string $origin,
        array $options,
        bool $userVerified,
        ?string $name = null,
    ): array {
        return $this->call('registerPasskey', [
            'origin' => $origin,
            'options' => $options,
            'userVerified' => $userVerified,
            'name' => $name,
        ]);
    }

    /**
     * Sign in to the website at `$origin` with a passkey, from the
     * `PublicKeyCredentialRequestOptionsJSON` it gave `navigator.credentials.get()`.
     * `$resourceId`: the passkey the user chose, null for the only one.
     *
     * @param array<string, mixed> $options
     * @return array{resourceId: string, response: array<string, mixed>} `response` is what
     *     `get()` resolves to.
     */
    public function authenticateWithPasskey(
        string $origin,
        array $options,
        bool $userVerified,
        ?string $resourceId = null,
    ): array {
        return $this->call('authenticateWithPasskey', [
            'origin' => $origin,
            'options' => $options,
            'userVerified' => $userVerified,
            'resourceId' => $resourceId,
        ]);
    }

    /**
     * Update a resource from the fields to change: `name`, `password`, `totp`, `remove_totp`,
     * `expired`…; `expired: null` clears the expiry.
     *
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    public function updateResource(string $id, array $changes): array
    {
        return $this->call('updateResource', ['id' => $id, 'changes' => (object) $changes]);
    }

    /** Move a resource into a folder, or to the root with null. */
    public function moveResource(string $id, ?string $folderId): void
    {
        $this->call('moveResource', ['id' => $id, 'folderId' => $folderId]);
    }

    public function deleteResource(string $id): void
    {
        $this->call('deleteResource', ['id' => $id]);
    }

    /** @param list<string> $ids */
    public function deleteResources(array $ids): void
    {
        $this->call('deleteResources', ['ids' => $ids]);
    }

    /**
     * Share a resource with users and groups: `userIds`, `groupIds`, `permissionType` 1 (read),
     * 7 (update) or 15 (owner); -1 revokes.
     *
     * @param array<string, mixed> $share
     */
    public function shareResource(string $id, array $share): void
    {
        $this->call('shareResource', ['id' => $id] + $share);
    }

    /**
     * The resource types of the server, with the JSON Schemas of their `definition`.
     *
     * @return list<array<string, mixed>>
     */
    public function listResourceTypes(): array
    {
        return $this->call('listResourceTypes');
    }

    /**
     * How many times `$password` appears in known breaches, asked to Have I Been Pwned with the
     * first 5 characters of its SHA-1 only.
     */
    public function checkPasswordPwned(string $password): int
    {
        return $this->call('checkPasswordPwned', ['password' => $password]);
    }

    // ── Favorites, comments, tags ────────────────────────────────────────

    /** @return array<string, mixed> The favorite, whose `id` removes it. */
    public function addFavorite(string $resourceId): array
    {
        return $this->call('addFavorite', ['resourceId' => $resourceId]);
    }

    public function removeFavorite(string $favoriteId): void
    {
        $this->call('removeFavorite', ['favoriteId' => $favoriteId]);
    }

    /** @return list<array<string, mixed>> */
    public function getComments(string $resourceId): array
    {
        return $this->call('getComments', ['resourceId' => $resourceId]);
    }

    /**
     * A comment on a resource, answering `$parentId` when given.
     *
     * @return array<string, mixed>
     */
    public function createComment(string $resourceId, string $content, ?string $parentId = null): array
    {
        return $this->call('createComment', [
            'resourceId' => $resourceId,
            'content' => $content,
            'parentId' => $parentId,
        ]);
    }

    public function deleteComment(string $id): void
    {
        $this->call('deleteComment', ['id' => $id]);
    }

    /** @return list<array<string, mixed>> */
    public function getTags(): array
    {
        return $this->call('getTags');
    }

    /** @return list<array<string, mixed>> The tags of the resource. */
    public function addTagToResource(string $resourceId, string $slug): array
    {
        return $this->call('addTagToResource', ['resourceId' => $resourceId, 'slug' => $slug]);
    }

    /**
     * Replace the tags of a resource.
     *
     * @param list<string> $slugs
     * @return list<array<string, mixed>>
     */
    public function setResourceTags(string $resourceId, array $slugs): array
    {
        return $this->call('setResourceTags', ['resourceId' => $resourceId, 'slugs' => $slugs]);
    }

    /** @return array<string, mixed> */
    public function renameTag(string $id, string $slug): array
    {
        return $this->call('renameTag', ['id' => $id, 'slug' => $slug]);
    }

    public function deleteTag(string $id): void
    {
        $this->call('deleteTag', ['id' => $id]);
    }

    // ── Folders ──────────────────────────────────────────────────────────

    /**
     * All folders, or those whose name holds `search`.
     *
     * @param array<string, mixed> $filter
     * @return list<array<string, mixed>>
     */
    public function listFolders(array $filter = []): array
    {
        return $this->call('listFolders', self::filter($filter));
    }

    /** @return array<string, mixed> */
    public function getFolder(string $id): array
    {
        return $this->call('getFolder', ['id' => $id]);
    }

    /**
     * A folder inside `$parentId`, whose permissions it gets, or at the root.
     *
     * @return array<string, mixed>
     */
    public function createFolder(string $name, ?string $parentId = null): array
    {
        return $this->call('createFolder', ['name' => $name, 'parentId' => $parentId]);
    }

    /** @return array<string, mixed> */
    public function renameFolder(string $id, string $name): array
    {
        return $this->call('renameFolder', ['id' => $id, 'name' => $name]);
    }

    /** Move a folder into another one, or to the root with null. */
    public function moveFolder(string $id, ?string $folderId): void
    {
        $this->call('moveFolder', ['id' => $id, 'folderId' => $folderId]);
    }

    /** Delete a folder: its content moves to the parent folder. */
    public function deleteFolder(string $id): void
    {
        $this->call('deleteFolder', ['id' => $id]);
    }

    /** Delete a folder with its sub-folders and resources. */
    public function deleteFolderWithContent(string $id): void
    {
        $this->call('deleteFolderWithContent', ['id' => $id]);
    }

    /** @return list<array<string, mixed>> */
    public function getFolderPermissions(string $id): array
    {
        return $this->call('getFolderPermissions', ['id' => $id]);
    }

    /** @return list<array<string, mixed>> The folders as a tree, from the root. */
    public function getFolderTree(): array
    {
        return $this->call('getFolderTree');
    }

    /**
     * Share a folder: `userIds`, `groupIds`, `permissionType`, and `withContent` for the
     * sub-folders and resources the user owns.
     *
     * @param array<string, mixed> $share
     */
    public function shareFolder(string $id, array $share): void
    {
        $this->call('shareFolder', ['id' => $id] + $share);
    }

    // ── Users ────────────────────────────────────────────────────────────

    /**
     * All users. `$filter`: `search`, `groupId`, `adminOnly`.
     *
     * @param array<string, mixed> $filter
     * @return list<array<string, mixed>>
     */
    public function listUsers(array $filter = []): array
    {
        return $this->call('listUsers', self::filter($filter));
    }

    /** @return array<string, mixed> */
    public function getUser(string $id): array
    {
        return $this->call('getUser', ['id' => $id]);
    }

    /**
     * Invite a user: `username`, `firstName`, `lastName`, `role` (`user` by default).
     *
     * @param array<string, mixed> $newUser
     * @return array<string, mixed>
     */
    public function createUser(array $newUser): array
    {
        return $this->call('createUser', ['newUser' => $newUser]);
    }

    /**
     * Change `firstName`, `lastName` or `role`.
     *
     * @param array<string, mixed> $changes
     * @return array<string, mixed>
     */
    public function updateUser(string $id, array $changes): array
    {
        return $this->call('updateUser', ['id' => $id, 'changes' => (object) $changes]);
    }

    public function deleteUser(string $id): void
    {
        $this->call('deleteUser', ['id' => $id]);
    }

    /** @return array<string, mixed> What the server says a deletion would need. */
    public function deleteUserDryRun(string $id): array
    {
        return $this->call('deleteUserDryRun', ['id' => $id]);
    }

    /**
     * What the user alone owns or manages: `resources`, `folders`, `groups`, `groups_to_delete`.
     *
     * @return array<string, mixed>
     */
    public function userDeleteBlockers(string $id): array
    {
        return $this->call('userDeleteBlockers', ['id' => $id]);
    }

    /** Delete a user, giving what they alone own or manage to `$successorId` first. */
    public function deleteUserWithTransfer(string $id, string $successorId): void
    {
        $this->call('deleteUserWithTransfer', ['id' => $id, 'successorId' => $successorId]);
    }

    /**
     * The users and groups a resource or folder can be shared with, whose name holds `$search`.
     *
     * @return list<array<string, mixed>>
     */
    public function searchAros(string $search): array
    {
        return $this->call('searchAros', ['search' => $search]);
    }

    // ── Groups ───────────────────────────────────────────────────────────

    /** @return list<array<string, mixed>> */
    public function listGroups(): array
    {
        return $this->call('listGroups');
    }

    /** @return array<string, mixed> */
    public function getGroup(string $id): array
    {
        return $this->call('getGroup', ['id' => $id]);
    }

    /**
     * A group: `name`, `memberIds`, `managerIds` (one at least).
     *
     * @param array<string, mixed> $newGroup
     * @return array<string, mixed>
     */
    public function createGroup(array $newGroup): array
    {
        return $this->call('createGroup', ['newGroup' => $newGroup]);
    }

    /**
     * Rename (`name`), add members and managers (`addMemberIds`, `addManagerIds`), remove
     * members (`removeMemberIds`). Members added get the secrets of the group.
     *
     * @param array<string, mixed> $changes
     * @return array<string, mixed>|null
     */
    public function updateGroup(string $id, array $changes): ?array
    {
        return $this->call('updateGroup', ['id' => $id, 'changes' => (object) $changes]);
    }

    public function deleteGroup(string $id): void
    {
        $this->call('deleteGroup', ['id' => $id]);
    }

    /** @return array<string, mixed> */
    public function deleteGroupDryRun(string $id): array
    {
        return $this->call('deleteGroupDryRun', ['id' => $id]);
    }

    /** @return array<string, mixed> What the group alone owns. */
    public function groupDeleteBlockers(string $id): array
    {
        return $this->call('groupDeleteBlockers', ['id' => $id]);
    }

    /** Delete a group, giving what it alone owns to `$successorId` first. */
    public function deleteGroupWithTransfer(string $id, string $successorId): void
    {
        $this->call('deleteGroupWithTransfer', ['id' => $id, 'successorId' => $successorId]);
    }

    // ── Settings of the organization ─────────────────────────────────────

    /** @return array<string, mixed> The password policies, or the defaults of the extension. */
    public function getPasswordPolicies(): array
    {
        return $this->call('getPasswordPolicies');
    }

    /**
     * @param array<string, mixed> $policies
     * @return array<string, mixed>
     */
    public function savePasswordPolicies(array $policies): array
    {
        return $this->call('savePasswordPolicies', ['policies' => $policies]);
    }

    /** @return array<string, mixed> */
    public function getPasswordExpirySettings(): array
    {
        return $this->call('getPasswordExpirySettings');
    }

    /**
     * @param array<string, mixed> $settings
     * @return array<string, mixed>
     */
    public function savePasswordExpirySettings(array $settings): array
    {
        return $this->call('savePasswordExpirySettings', ['settings' => (object) $settings]);
    }

    public function deletePasswordExpirySettings(string $id): void
    {
        $this->call('deletePasswordExpirySettings', ['id' => $id]);
    }

    /** @return array<string, mixed> Which metadata versions the organization creates and allows. */
    public function getMetadataTypesSettings(): array
    {
        return $this->call('getMetadataTypesSettings');
    }

    /**
     * @param array<string, mixed> $settings
     * @return array<string, mixed>
     */
    public function saveMetadataTypesSettings(array $settings): array
    {
        return $this->call('saveMetadataTypesSettings', ['settings' => (object) $settings]);
    }

    /** @return array<string, mixed> */
    public function getMetadataKeysSettings(): array
    {
        return $this->call('getMetadataKeysSettings');
    }

    /**
     * @param array<string, mixed> $settings
     * @return array<string, mixed>
     */
    public function saveMetadataKeysSettings(array $settings): array
    {
        return $this->call('saveMetadataKeysSettings', ['settings' => (object) $settings]);
    }
}
