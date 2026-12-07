// Annotated test file for kotlin-gradle-hardcoded-credentials. Deliberately vulnerable: do not run.
plugins {
    `maven-publish`
}

repositories {
    maven {
        url = uri("https://repo.example.com/releases")
        credentials {
            // ok: kotlin-gradle-hardcoded-credentials
            username = "deploy"
            // ruleid: kotlin-gradle-hardcoded-credentials
            password = "s3cr3t-Passw0rd"
        }
    }
    maven {
        url = uri("https://repo.example.com/private")
        credentials {
            username = providers.gradleProperty("repoUser").get()
            // ok: kotlin-gradle-hardcoded-credentials
            password = providers.gradleProperty("repoPassword").get()
        }
    }
    maven {
        url = uri("https://repo.example.com/env")
        credentials {
            username = System.getenv("REPO_USER")
            // ok: kotlin-gradle-hardcoded-credentials
            password = System.getenv("REPO_PASSWORD")
        }
    }
    maven {
        url = uri("https://repo.example.com/tpl")
        credentials {
            // ok: kotlin-gradle-hardcoded-credentials
            password = "${System.getenv("REPO_PASSWORD")}"
        }
    }
}

publishing {
    repositories {
        maven {
            credentials {
                // ruleid: kotlin-gradle-hardcoded-credentials
                password.set("hunter2")
            }
        }
    }
}

// ok: kotlin-gradle-hardcoded-credentials
val password = "not-in-credentials-block"
