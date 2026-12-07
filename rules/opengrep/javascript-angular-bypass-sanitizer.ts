// Annotated test file for javascript-angular-bypass-sanitizer. Deliberately vulnerable: do not run.
import { Component, SecurityContext } from "@angular/core";
import { DomSanitizer, SafeHtml } from "@angular/platform-browser";
import DOMPurify from "dompurify";

@Component({ selector: "app-comment", template: "<div [innerHTML]=\"body\"></div>" })
export class CommentComponent {
  body: SafeHtml;
  constructor(private sanitizer: DomSanitizer) {}

  show(comment: { html: string }) {
    // ruleid: javascript-angular-bypass-sanitizer
    this.body = this.sanitizer.bypassSecurityTrustHtml(comment.html);
  }

  embed(url: string) {
    // ruleid: javascript-angular-bypass-sanitizer
    return this.sanitizer.bypassSecurityTrustResourceUrl("https://player.example.com/" + url);
  }

  link(href: string) {
    // ruleid: javascript-angular-bypass-sanitizer
    return this.sanitizer.bypassSecurityTrustUrl(href);
  }

  icon() {
    // ok: javascript-angular-bypass-sanitizer
    return this.sanitizer.bypassSecurityTrustHtml("<svg viewBox='0 0 1 1'></svg>");
  }

  cleaned(comment: { html: string }) {
    // ok: javascript-angular-bypass-sanitizer
    return this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(comment.html));
  }

  sanitized(comment: { html: string }) {
    // ok: javascript-angular-bypass-sanitizer
    return this.sanitizer.sanitize(SecurityContext.HTML, comment.html);
  }
}

angular.module("app").controller("Ctrl", function ($scope, $sce) {
  // ruleid: javascript-angular-bypass-sanitizer
  $scope.html = $sce.trustAsHtml($scope.comment.body);
  // ruleid: javascript-angular-bypass-sanitizer
  $scope.url = $sce.trustAs($sce.RESOURCE_URL, $scope.src);
  // ok: javascript-angular-bypass-sanitizer
  $scope.logo = $sce.trustAsHtml("<b>Logo</b>");
});

angular.module("app").config(function ($sceProvider) {
  // ruleid: javascript-angular-bypass-sanitizer
  $sceProvider.enabled(false);
});
