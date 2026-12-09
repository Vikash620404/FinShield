package com.finshield.error;

/** An error whose status and message are safe to send to the client as {"error": message}. */
public class ApiException extends RuntimeException {

    private final int status;

    public ApiException(int status, String message) {
        super(message);
        this.status = status;
    }

    public int status() { return status; }

    public static ApiException badRequest(String message) { return new ApiException(400, message); }
    public static ApiException unauthorized(String message) { return new ApiException(401, message); }
    public static ApiException conflict(String message) { return new ApiException(409, message); }
    public static ApiException notFound() { return new ApiException(404, "Not found"); }
}
