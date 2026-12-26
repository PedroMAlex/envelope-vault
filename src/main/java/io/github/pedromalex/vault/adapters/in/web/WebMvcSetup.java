package io.github.pedromalex.vault.adapters.in.web;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/** Puts the scope check in front of every controller. */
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
}
