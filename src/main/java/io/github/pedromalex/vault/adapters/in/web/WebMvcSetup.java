package io.github.pedromalex.vault.adapters.in.web;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/** Puts the scope check in front of every controller, and serves the console's static files. */
@Configuration(proxyBeanMethods = false)
class WebMvcSetup implements WebMvcConfigurer {

    private final ConsoleSessions sessions;

    WebMvcSetup(ConsoleSessions sessions) {
        this.sessions = sessions;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new ScopeInterceptor(sessions));
    }

    /**
     * Replaces Spring Boot's default static mapping (switched off in application.properties) with one that falls
     * back to the console's page. Controllers are matched first, so this only answers what no controller maps.
     *
     * <p>No resource cache: it would keep one entry per distinct path, and every console path resolves to the page
     * without an API key or a rate limit, so anyone could fill the heap of the single instance with made-up URLs (T9).
     */
    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/**")
                .addResourceLocations("classpath:/static/")
                .resourceChain(false)
                .addResolver(new ConsolePageResolver());
    }
}
