package com.diagnostiq.demo;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.base.Joiner;
import java.util.Map;
import org.apache.commons.text.StringSubstitutor;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class App {
    private static final Logger LOG = LogManager.getLogger(App.class);

    public static String greet(String name) {
        return new StringSubstitutor(Map.of("name", name)).replace("Hello, ${name}");
    }

    public static void main(String[] args) throws Exception {
        String user = args.length > 0 ? args[0] : "world";
        LOG.info("Request from {}", user);
        System.out.println(greet(user));
        System.out.println(new ObjectMapper().writeValueAsString(Map.of("user", user)));
        System.out.println(Joiner.on(", ").join(args));
    }
}
