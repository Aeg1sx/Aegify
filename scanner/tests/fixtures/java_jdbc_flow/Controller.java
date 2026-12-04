package catalog;
import org.springframework.web.bind.annotation.*;
@RestController
class Controller {
    private final CatalogService service;
    Controller(CatalogService service) { this.service = service; }
    @GetMapping("/catalog")
    public void catalog(@RequestParam String sort) throws Exception {
        service.lookup(sort);
    }
}
