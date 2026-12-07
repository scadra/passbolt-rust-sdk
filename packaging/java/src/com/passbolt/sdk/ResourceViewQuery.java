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
 * The options of {@link PassboltClient#listResourceViews}, by name: an option left unset keeps
 * its default.
 *
 * <pre>{@code
 * List<ResourceView> views = new ResourceViewQuery().search("github").withSecrets().list(client);
 * }</pre>
 */
public final class ResourceViewQuery {
    private String search;
    private boolean withSecrets;
    private boolean favoritesOnly;
    private boolean ownedByMe;

    /** Starts with no filter and no secret. */
    public ResourceViewQuery() {
    }

    /** Only the resources whose decrypted name matches this search. */
    public ResourceViewQuery search(String search) {
        this.search = search;
        return this;
    }

    /** Decrypts their secrets too; a view that does not decrypt has an {@code error}. */
    public ResourceViewQuery withSecrets() {
        this.withSecrets = true;
        return this;
    }

    /** Only the resources the user marked as favorite. */
    public ResourceViewQuery favoritesOnly() {
        this.favoritesOnly = true;
        return this;
    }

    /** Only the resources the user owns. */
    public ResourceViewQuery ownedByMe() {
        this.ownedByMe = true;
        return this;
    }

    /** Lists the views of the resources that pass the filter. */
    public List<ResourceView> list(PassboltClient client) throws PassboltException {
        return client.listResourceViews(search, withSecrets, favoritesOnly, ownedByMe);
    }
}
