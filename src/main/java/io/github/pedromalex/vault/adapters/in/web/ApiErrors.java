package io.github.pedromalex.vault.adapters.in.web;

import io.github.pedromalex.vault.domain.BootstrapRefusedException;
import io.github.pedromalex.vault.domain.ClientNameTakenException;
import io.github.pedromalex.vault.domain.ClientNotFoundException;
import io.github.pedromalex.vault.domain.InvalidPathPolicyException;
import io.github.pedromalex.vault.domain.InvalidSecretPathException;
import io.github.pedromalex.vault.domain.MasterKeyIncidentInProgressException;
import io.github.pedromalex.vault.domain.NoNewMasterKeyException;
import io.github.pedromalex.vault.domain.PolicyNotFoundException;
import io.github.pedromalex.vault.domain.SecretAlreadyExistsException;
import io.github.pedromalex.vault.domain.SecretIntegrityException;
import io.github.pedromalex.vault.domain.SecretNotFoundException;
import io.github.pedromalex.vault.domain.VersionConflictException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

/**
 * Turns failures into a small, fixed error body. Nothing from an exception that could carry data
 * reaches the client or the log: no stack traces, no messages from crypto or the database (T7).
 */
@RestControllerAdvice
class ApiErrors {

    private static final Logger log = LoggerFactory.getLogger(ApiErrors.class);

    record ErrorBody(String error, String message) {
    }

    @ExceptionHandler(InvalidSecretPathException.class)
    ResponseEntity<ErrorBody> invalidPath(InvalidSecretPathException e) {
        return error(HttpStatus.BAD_REQUEST, "invalid_path", e.getMessage());
    }

    @ExceptionHandler(InvalidPathPolicyException.class)
    ResponseEntity<ErrorBody> invalidPolicy(InvalidPathPolicyException e) {
        return error(HttpStatus.BAD_REQUEST, "invalid_policy", e.getMessage());
    }

    @ExceptionHandler(InvalidRequestException.class)
    ResponseEntity<ErrorBody> invalidRequest(InvalidRequestException e) {
        return error(HttpStatus.BAD_REQUEST, "invalid_request", e.getMessage());
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    ResponseEntity<ErrorBody> invalidParameter(MethodArgumentTypeMismatchException e) {
        return error(HttpStatus.BAD_REQUEST, "invalid_request", "\"" + e.getName() + "\" has an invalid value");
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<ErrorBody> unreadableBody() {
        return error(HttpStatus.BAD_REQUEST, "invalid_request", "the body must be JSON like {\"value\": \"...\"}");
    }

    // One answer for a disabled bootstrap, a wrong token and a bootstrap already done.
    @ExceptionHandler(BootstrapRefusedException.class)
    ResponseEntity<ErrorBody> bootstrapRefused() {
        return error(HttpStatus.FORBIDDEN, "bootstrap_refused", "the bootstrap is not available");
    }

    @ExceptionHandler(ClientNameTakenException.class)
    ResponseEntity<ErrorBody> clientNameTaken() {
        return error(HttpStatus.CONFLICT, "name_taken", "a client with this name already exists");
    }

    @ExceptionHandler(MasterKeyIncidentInProgressException.class)
    ResponseEntity<ErrorBody> incidentInProgress() {
        return error(HttpStatus.CONFLICT, "incident_in_progress",
                "a master key incident is running; start the rotation after it ends");
    }

    @ExceptionHandler(NoNewMasterKeyException.class)
    ResponseEntity<ErrorBody> noNewMasterKey() {
        return error(HttpStatus.CONFLICT, "no_new_master_key",
                "add a new key to the master keyset, promote it and restart the vault before starting an incident");
    }

    @ExceptionHandler(ForbiddenException.class)
    ResponseEntity<ErrorBody> forbidden() {
        return error(HttpStatus.FORBIDDEN, "forbidden", "this API key may not use this route");
    }

    // Only a forged request or a console bug ends here, so the answer names what is missing and nothing more (T11).
    @ExceptionHandler(CsrfRefusedException.class)
    ResponseEntity<ErrorBody> csrfRefused() {
        return error(HttpStatus.FORBIDDEN, "csrf_refused",
                "a session request that changes state needs the X-CSRF-Token header and the vault's Origin");
    }

    @ExceptionHandler(ClientNotFoundException.class)
    ResponseEntity<ErrorBody> clientNotFound() {
        return error(HttpStatus.NOT_FOUND, "not_found", "no client with this id");
    }

    @ExceptionHandler(PolicyNotFoundException.class)
    ResponseEntity<ErrorBody> policyNotFound() {
        return error(HttpStatus.NOT_FOUND, "not_found", "the client does not have this policy");
    }

    // A forbidden path ends here too, with the very same body: the caller cannot tell the two apart (T9).
    @ExceptionHandler(SecretNotFoundException.class)
    ResponseEntity<ErrorBody> notFound() {
        return error(HttpStatus.NOT_FOUND, "not_found", "no secret at this path");
    }

    // A PUT on an existing path adds a version, so both exceptions only mean another writer won a race.
    @ExceptionHandler({SecretAlreadyExistsException.class, VersionConflictException.class})
    ResponseEntity<ErrorBody> concurrentUpdate() {
        return error(HttpStatus.CONFLICT, "concurrent_update", "another update to this secret happened at the same time; retry");
    }

    @ExceptionHandler(SecretIntegrityException.class)
    ResponseEntity<ErrorBody> integrity() {
        // Stored data was altered or moved between records (T2). It deserves attention, not details.
        log.warn("a stored secret failed its integrity check");
        return internalError();
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<ErrorBody> unexpected(Exception e) {
        // Spring's own web exceptions (unknown route, wrong method, wrong media type…) already carry
        // the right status; keep it, but not their message.
        if (e instanceof ErrorResponse response) {
            return ResponseEntity.status(response.getStatusCode())
                    .body(new ErrorBody("request_error", "the request could not be processed"));
        }
        log.error("unexpected failure of type {}", e.getClass().getName());
        return internalError();
    }

    private static ResponseEntity<ErrorBody> internalError() {
        return error(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", "the request could not be completed");
    }

    private static ResponseEntity<ErrorBody> error(HttpStatus status, String code, String message) {
        return ResponseEntity.status(status).body(new ErrorBody(code, message));
    }
}
