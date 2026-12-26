package io.github.pedromalex.vault.adapters.in.web;

import java.io.IOException;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.resource.PathResourceResolver;

/**
 * Serves the console's built files and, for any other console path, its single page: the console routes in the
 * browser, so a reload or a link to {@code /clients/…} must open {@code index.html} (ADR-0005 decision 1).
 *
 * <p>API paths never fall back: an unknown {@code /v1/…} stays a 404 instead of answering with HTML. Neither do
 * missing files under {@code assets/}, so a stale script reference fails plainly.
 */
class ConsolePageResolver extends PathResourceResolver {

    static final String PAGE = "index.html";

    @Override
    protected Resource getResource(String resourcePath, Resource location) throws IOException {
        // The parent also refuses paths that would leave the location, such as "../".
        Resource file = super.getResource(resourcePath, location);
        if (file != null) {
            return file;
        }
        if (RequestPaths.isApi("/" + resourcePath) || resourcePath.startsWith("assets/")) {
            return null;
        }
        return super.getResource(PAGE, location);
    }
}
