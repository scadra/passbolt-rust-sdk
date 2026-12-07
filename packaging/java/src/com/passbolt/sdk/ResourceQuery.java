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
 * The filters of {@link PassboltClient#listResources}, by name: a filter left unset is not
 * applied.
 *
 * <pre>{@code
 * List<Resource> mine = new ResourceQuery().search("github").ownedByMe().list(client);
 * }</pre>
 */
public final class ResourceQuery {
    private String search;
    private boolean favoritesOnly;
    private boolean ownedByMe;

    /** Starts with no filter: every resource the user can read. */
    public ResourceQuery() {
    }

    /** Only the resources whose name contains this text. */
    public ResourceQuery search(String search) {
        this.search = search;
        return this;
    }

    /** Only the user's favorites. */
    public ResourceQuery favoritesOnly() {
        this.favoritesOnly = true;
        return this;
    }

    /** Only the resources the user owns. */
    public ResourceQuery ownedByMe() {
        this.ownedByMe = true;
        return this;
    }

    /** Lists the resources that pass the filters. */
    public List<Resource> list(PassboltClient client) throws PassboltException {
        return client.listResources(search, favoritesOnly, ownedByMe);
    }
}
