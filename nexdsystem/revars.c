#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_LINES 10000
#define MAX_LINE_LEN 2048
#define MAX_ERRORS 1000

// ============================
// Struct Definitions
// ============================

typedef struct {
    int line_no;
    char message[256];
} ValidationError;

typedef struct {
    ValidationError errors[MAX_ERRORS];
    int error_count;
} ValidationResult;

// ============================
// Utility Functions
// ============================

// Check valid identifier character
int is_valid_id_char(char c) {
    return isalnum(c) || c == '_';
}

// Left trim
static char *ltrim_c(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    return s;
}

// Lowercase string
static void str_tolower_inplace(char *s) {
    for (; *s; s++)
        *s = (char)tolower((unsigned char)*s);
}

// ============================
// Validation Helpers
// ============================

// Validate template name
int validate_template_name(const char *name, int name_len) {
    if (name_len == 0) return 0;

    if (!isalpha(name[0]) && name[0] != '_')
        return 0;

    for (int i = 1; i < name_len; i++) {
        if (!is_valid_id_char(name[i]))
            return 0;
    }
    return 1;
}

// Check bracket balance
int check_bracket_balance(const char *line) {
    int paren = 0, bracket = 0, brace = 0;

    for (int i = 0; line[i]; i++) {
        switch (line[i]) {
            case '(': paren++; break;
            case ')': if (--paren < 0) return 0; break;

            case '[': bracket++; break;
            case ']': if (--bracket < 0) return 0; break;

            case '{': brace++; break;
            case '}': if (--brace < 0) return 0; break;
        }
    }

    return (paren == 0 && bracket == 0 && brace == 0);
}

// ============================
// Preprocess Content
// ============================
// Remove comments:
//   Single line: >>>
//   Multi-line: << >>

char* preprocess_content(const char *content) {
    if (!content) return NULL;

    size_t len = strlen(content);
    char *result = (char*)malloc(len + 1);

    int pos = 0;
    int in_multiline = 0;

    for (size_t i = 0; i < len; i++) {

        // Start multiline <<
        if (i < len - 1 && content[i] == '<' && content[i+1] == '<') {
            in_multiline = 1;
            i++;
            continue;
        }

        // End multiline >>
        if (i < len - 1 && content[i] == '>' && content[i+1] == '>' && in_multiline) {
            in_multiline = 0;
            i++;
            continue;
        }

        // Single line >>>
        if (i < len - 2 && content[i] == '>' && content[i+1] == '>' && content[i+2] == '>') {
            while (i < len && content[i] != '\n') i++;
            if (i < len) result[pos++] = '\n';
            continue;
        }

        if (!in_multiline) {
            result[pos++] = content[i];
        }
    }

    result[pos] = '\0';
    return result;
}

// ============================
// Main Validation
// ============================

__declspec(dllexport)
ValidationResult* validate_nexd(const char *content) {

    ValidationResult *result = (ValidationResult*)malloc(sizeof(ValidationResult));
    result->error_count = 0;

    if (!content) {
        result->errors[0].line_no = 0;
        strcpy(result->errors[0].message, "Empty content");
        result->error_count = 1;
        return result;
    }

    // Preprocess
    char *cleaned = preprocess_content(content);
    if (!cleaned) {
        result->errors[0].line_no = 0;
        strcpy(result->errors[0].message, "Failed to preprocess");
        result->error_count = 1;
        return result;
    }

    char *copy = strdup(cleaned);
    free(cleaned);

    int line_no = 1;
    int in_template = 0;
    int template_start = 0;

    char template_buffer[MAX_LINE_LEN * 5] = {0};
    char template_raw[MAX_LINE_LEN * 5] = {0};

    char *seen_names[MAX_LINES];
    int seen_count = 0;

    char *line = strtok(copy, "\n");

    while (line && line_no <= MAX_LINES) {

        char *trimmed = ltrim_c(line);

        // Skip empty
        if (*trimmed == '\0') {
            line = strtok(NULL, "\n");
            line_no++;
            continue;
        }

        char *colon = strchr(trimmed, ':');

        // ================= TEMPLATE START =================
        if (colon && !in_template) {

            strcpy(template_buffer, trimmed);

            template_raw[0] = '\0';
            strcat(template_raw, trimmed);
            strcat(template_raw, "\n");

            template_start = line_no;

            int name_len = colon - trimmed;

            // Validate name
            if (!validate_template_name(trimmed, name_len)) {
                result->errors[result->error_count++] =
                    (ValidationError){ line_no, "Invalid template name" };
            }

            // Duplicate check
            char namebuf[512];
            strncpy(namebuf, trimmed, name_len);
            namebuf[name_len] = '\0';

            char *nm = ltrim_c(namebuf);

            char lower[512];
            strcpy(lower, nm);
            str_tolower_inplace(lower);

            int dup = 0;
            for (int i = 0; i < seen_count; i++) {
                if (strcmp(seen_names[i], lower) == 0) {
                    dup = 1;
                    break;
                }
            }

            if (dup) {
                result->errors[result->error_count++] =
                    (ValidationError){ line_no, "Duplicate template name" };
            } else {
                seen_names[seen_count++] = strdup(lower);
            }

            // Check '(' after :
            char *after = colon + 1;
            while (*after && isspace((unsigned char)*after)) after++;

            if (*after != '(') {
                result->errors[result->error_count++] =
                    (ValidationError){ line_no, "Expected '(' after ':'" };
            }

            // Single line or multi-line
            if (!check_bracket_balance(template_buffer)) {
                in_template = 1;
            }
        }

        // ================= TEMPLATE CONTINUATION =================
        else if (in_template) {

            strcat(template_buffer, " ");
            strcat(template_buffer, trimmed);

            strcat(template_raw, trimmed);
            strcat(template_raw, "\n");

            if (check_bracket_balance(template_buffer)) {
                in_template = 0;

                // Validate multiline structure
                char *open = strchr(template_raw, '(');
                char *close = strrchr(template_raw, ')');

                if (!open || !close) {
                    result->errors[result->error_count++] =
                        (ValidationError){ template_start, "Malformed parentheses" };
                }
            }
        }

        line = strtok(NULL, "\n");
        line_no++;
    }

    free(copy);

    // Unclosed template
    if (in_template) {
        result->errors[result->error_count++] =
            (ValidationError){ template_start, "Incomplete template" };
    }

    return result;
}

// ============================
// Accessors
// ============================

__declspec(dllexport)
int get_error_line(ValidationResult *result, int index) {
    if (index < 0 || index >= result->error_count) return -1;
    return result->errors[index].line_no;
}

__declspec(dllexport)
const char* get_error_message(ValidationResult *result, int index) {
    if (index < 0 || index >= result->error_count) return "";
    return result->errors[index].message;
}

__declspec(dllexport)
int get_error_count(ValidationResult *result) {
    return result->error_count;
}

__declspec(dllexport)
void free_result(ValidationResult *result) {
    if (result) free(result);
}