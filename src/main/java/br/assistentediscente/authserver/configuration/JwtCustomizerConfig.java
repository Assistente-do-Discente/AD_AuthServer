package br.assistentediscente.authserver.configuration;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

@Configuration
public class JwtCustomizerConfig {

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtCustomizer() {
        return (context) -> {
            if (context.getTokenType().getValue().equals("access_token")) {
                var principal = context.getPrincipal();

                if (principal instanceof ADAuthenticationToken adAuth) {
                    context.getClaims().claim("institution_id", adAuth.getInstitutionId());
                }
            }
        };
    }
}
