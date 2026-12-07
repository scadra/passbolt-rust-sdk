// Passbolt ~ Open source password manager for teams
// Copyright (c) Passbolt SA (https://www.passbolt.com)
//
// Licensed under GNU Affero General Public License version 3 of the or any later version.
// For full copyright and license information, please see the LICENSE
// Redistributions of files must retain the above copyright notice.
//
// @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
// @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
// @link          https://www.passbolt.com Passbolt(tm)
// @since         0.2.0

package com.passbolt.sdk;

import java.util.List;

/**
 * The filters of {@link PassboltClient#listUsers}, by name: a filter left unset is not applied.
 *
 * <pre>{@code
 * List<User> admins = new UserQuery().adminOnly().list(client);
 * }</pre>
 */
public final class UserQuery {
    private String search;
    private String groupId;
    private boolean adminOnly;

    /** Starts with no filter: every user. */
    public UserQuery() {
    }

    /** Only the users whose name or username contains this text. */
    public UserQuery search(String search) {
        this.search = search;
        return this;
    }

    /** Only the members of this group. */
    public UserQuery groupId(String groupId) {
        this.groupId = groupId;
        return this;
    }

    /** Only the administrators. */
    public UserQuery adminOnly() {
        this.adminOnly = true;
        return this;
    }

    /** Lists the users that pass the filters. */
    public List<User> list(PassboltClient client) throws PassboltException {
        return client.listUsers(search, groupId, adminOnly);
    }
}
