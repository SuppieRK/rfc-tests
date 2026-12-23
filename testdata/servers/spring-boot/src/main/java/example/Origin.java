package example;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.config.annotation.EnableWebSocket;
import org.springframework.web.socket.config.annotation.WebSocketConfigurer;
import org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry;
import org.springframework.web.socket.handler.TextWebSocketHandler;

@SpringBootApplication
@EnableWebSocket
@RestController
public class Origin implements WebSocketConfigurer {
    public static void main(String[] args) {
        SpringApplication.run(Origin.class, args);
    }

    @GetMapping("/static/file")
    String file() {
        return "0123456789";
    }

    @Override
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        registry.addHandler(new TextWebSocketHandler() {
            @Override
            protected void handleTextMessage(WebSocketSession session, TextMessage message)
                    throws IOException {
                session.sendMessage(message);
            }
        }, "/websocket");
    }

    @GetMapping(value = "/events", produces = "text/event-stream;charset=UTF-8")
    String events() {
        return "data: ready\n\n";
    }

    @RequestMapping(path = "/echo", method = {RequestMethod.POST, RequestMethod.OPTIONS})
    byte[] echo(HttpServletRequest request) throws IOException {
        return request.getInputStream().readAllBytes();
    }

    @PostMapping("/upload")
    byte[] upload(@RequestParam("file") MultipartFile file) throws IOException {
        return file.getBytes();
    }

    @GetMapping("/field")
    byte[] field(HttpServletRequest request) {
        String value = request.getHeader("X-Example");
        return value == null ? new byte[0] : value.getBytes(StandardCharsets.ISO_8859_1);
    }

    @PostMapping(path = "/message", consumes = "message/http")
    ResponseEntity<String> message(@RequestBody byte[] body) {
        // Read only the embedded response headers. Unfold continuation lines.
        String message = new String(body, StandardCharsets.ISO_8859_1);
        int end = message.indexOf("\r\n\r\n");
        if (!message.startsWith("HTTP/") || end < 0) {
            return ResponseEntity.badRequest().build();
        }
        String headers = message.substring(0, end).replaceAll("\r\n[ \t]+", " ");
        for (String line : headers.split("\r\n")) {
            if (line.regionMatches(true, 0, "X-Example:", 0, 10)) {
                return ResponseEntity.ok(line.substring(10).strip());
            }
        }
        return ResponseEntity.ok("");
    }

    @GetMapping("/self")
    ResponseEntity<String> self(HttpServletRequest request) {
        String host = request.getServerName();
        if (!"app.example.test".equalsIgnoreCase(host) && !"other.example.test".equalsIgnoreCase(host)) {
            return ResponseEntity.badRequest().build();
        }
        String query = request.getQueryString();
        return ResponseEntity.ok(request.getRequestURL().toString() + (query == null ? "" : "?" + query));
    }

    @GetMapping("/busy")
    ResponseEntity<Void> busy() {
        return ResponseEntity.status(503).build();
    }

    @GetMapping("/login")
    ResponseEntity<Void> login() {
        return ResponseEntity.status(401).header("WWW-Authenticate", "Basic realm=\"example\"").build();
    }

    @GetMapping("/moved")
    ResponseEntity<Void> moved() {
        return ResponseEntity.status(302).header("Location", "/static/file").build();
    }

    @GetMapping("/down")
    ResponseEntity<Void> down() {
        return ResponseEntity.status(503).header("Retry-After", "30").build();
    }

    @GetMapping("/headers")
    ResponseEntity<Void> headers() {
        return ResponseEntity.ok().header("Link", "</static/file>; rel=\"next\"")
                .header("Cache-Control", "no-store").build();
    }
}
