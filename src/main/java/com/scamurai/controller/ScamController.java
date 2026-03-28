package com.scamurai.controller;

import com.scamurai.model.ScamResponse;
import com.scamurai.service.AIService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
@CrossOrigin(origins = "*")
public class ScamController {

    @Autowired
    private AIService aiService;

    @PostMapping(value = "/api/analyze", consumes = {"text/plain", "text/plain;charset=UTF-8"})
    public ScamResponse analyze(@RequestBody String message) {
        return aiService.analyzeText(message);
    }
}